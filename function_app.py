import sys
import json
import uuid
import os
import functools
import hmac
import azure.functions as func
import logging
from datetime import datetime, timezone
from azure.core import MatchConditions
from azure.core.exceptions import ResourceModifiedError, ResourceNotFoundError
from azure.data.tables import TableClient, UpdateMode
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.monitor.opentelemetry import configure_azure_monitor

# Initialize the Azure Function App with anonymous HTTP authentication
app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

event_logger = logging.getLogger("burger.events")
event_logger.setLevel(logging.INFO)

if os.getenv("APPLICATIONINSIGHTS_CONNECTION_STRING"):
    configure_azure_monitor(logger_name="burger.events")

BURGER_PARTITION = "burgers"

@functools.lru_cache(maxsize=1)
def get_burgers_table():
    return TableClient(
        endpoint=os.environ["BURGERS_TABLE_ENDPOINT"],
        table_name=os.environ["BURGERS_TABLE_NAME"],
        credential=DefaultAzureCredential(),
    )


def to_burger(entity):
    return {
        "id": entity["RowKey"],
        "name": entity["name"],
        "category": entity["category"],
        "price": entity["price"],
        "ingredients": json.loads(entity["ingredients"]),
        "isSpicy": entity["isSpicy"],
        "needsReview": entity.get("needsReview", False),
    }

# Helper function to create HTTP responses with JSON content
def make_response(body, status_code=200):
    if not isinstance(body, str):
        body = json.dumps(body)
    return func.HttpResponse(
        body,
        status_code=status_code,
        mimetype="application/json"
    )

class InvalidBurger(ValueError):
    pass


def validated_fields(req, creating=False):
    try:
        body = req.get_json()
    except ValueError as exc:
        raise InvalidBurger("Malformed JSON.") from exc
    if not isinstance(body, dict) or not body:
        raise InvalidBurger("Expected a nonempty JSON object.")
    fields = body.copy()
    allowed = {"name", "category", "price", "ingredients", "isSpicy"}
    if fields.keys() - allowed:
        raise InvalidBurger("Unknown fields: " + ", ".join(sorted(fields.keys() - allowed)))
    if creating and not {"name", "price"} <= fields.keys():
        raise InvalidBurger("'name' and 'price' are required.")
    for key in ("name", "category"):
        if key in fields and (not isinstance(fields[key], str) or not fields[key].strip()):
            raise InvalidBurger(f"'{key}' must be a nonempty string.")
    if "price" in fields:
        price = fields["price"]
        if type(price) not in (int, float) or not 0 < price <= sys.float_info.max:
            raise InvalidBurger("'price' must be a finite positive JSON number.")
        fields["price"] = float(price)
    if "isSpicy" in fields and not isinstance(fields["isSpicy"], bool):
        raise InvalidBurger("'isSpicy' must be true or false.")
    if "ingredients" in fields:
        items = fields["ingredients"]
        if not isinstance(items, list) or any(not isinstance(x, str) or not x.strip() for x in items):
            raise InvalidBurger("'ingredients' must be an array of nonempty strings.")
        fields["ingredients"] = json.dumps(items)
    return fields


def handle_exceptions(func_to_wrap):
    @functools.wraps(func_to_wrap)
    def wrapper(req):
        context = {"http_method": req.method, "operation": func_to_wrap.__name__}
        try:
            response = func_to_wrap(req)
        except InvalidBurger as exc:
            response = make_response({"error": str(exc)}, 400)
        except Exception:
            event_logger.exception("Burger operation failed", extra={**context, "status_code": 500})
            return make_response({"error": "Internal Server Error."}, 500)
        if response.status_code >= 400:
            event_logger.warning("Burger request rejected", extra={**context, "status_code": response.status_code})
        return response
    return wrapper

# Authorizing requests using an API key stored in Azure Key Vault
@functools.lru_cache(maxsize=1)
def get_expected_api_key() -> str:
    vault_url = os.environ.get("KEY_VAULT_URL")
    secret_name = os.environ.get("API_KEY_SECRET_NAME")
    if not vault_url or not secret_name:
        raise RuntimeError(
            "KEY_VAULT_URL and API_KEY_SECRET_NAME must be configured."
        )

    credential = DefaultAzureCredential()
    secret_client = SecretClient(vault_url=vault_url, credential=credential)
    secret_value = secret_client.get_secret(secret_name).value
    if not secret_value:
        raise RuntimeError("The configured API key secret is empty.")
    return secret_value


def authorize_request(req: func.HttpRequest) -> bool:
    client_key = req.headers.get("x-api-key")
    if not client_key:
        return False
    return hmac.compare_digest(client_key, get_expected_api_key())

# Route for managing burgers with GET, POST, PUT, DELETE methods
@app.route(route="burgers", methods=["GET", "POST", "PUT", "DELETE"])
@handle_exceptions
def manage_burgers(req: func.HttpRequest) -> func.HttpResponse:
    if not authorize_request(req):
        return make_response(
            {"error": "Unauthorized: Missing or invalid API key in 'x-api-key' header."},
            401,
        )

    table = get_burgers_table()
    method = req.method
    burger_id = req.params.get("id")

    if method == "POST":
        fields = validated_fields(req, creating=True)
        entity = {
            "PartitionKey": BURGER_PARTITION,
            "RowKey": str(uuid.uuid4()),
            "category": "Classic",
            "ingredients": "[]",
            "isSpicy": False,
            **fields,
        }
        table.create_entity(entity)
        return make_response(to_burger(entity), 201)

    if method == "GET" and burger_id is None:
        entities = table.query_entities(
            query_filter="PartitionKey eq @partition",
            parameters={"partition": BURGER_PARTITION},
        )
        return make_response([to_burger(entity) for entity in entities])

    if not burger_id or not burger_id.strip():
        return make_response({"error": "Missing 'id' query parameter."}, 400)

    try:
        entity = table.get_entity(BURGER_PARTITION, burger_id)
        if method == "GET":
            return make_response(to_burger(entity))

        version = {
            "etag": entity.metadata["etag"],
            "match_condition": MatchConditions.IfNotModified,
        }

        if method == "PUT":
            candidate = dict(entity)
            candidate.update(validated_fields(req))
            table.update_entity(candidate, mode=UpdateMode.MERGE, **version)
            return make_response(to_burger(candidate))

        deleted_burger = to_burger(entity)
        table.delete_entity(BURGER_PARTITION, burger_id, **version)
        return make_response(
            {"message": "Burger successfully deleted", "burger": deleted_burger}
        )
    except ResourceNotFoundError:
        return make_response({"error": "Burger ID does not exist."}, 404)
    except ResourceModifiedError:
        return make_response({"error": "Burger changed. Fetch it and retry."}, 409)

@app.route(route="burgers/validate", methods=["PATCH"])
@handle_exceptions
def validate_burgers(req: func.HttpRequest) -> func.HttpResponse:
    if not authorize_request(req):
        return make_response(
            {"error": "Missing or invalid API key in 'x-api-key' header."},
            401,
        )

    table = get_burgers_table()
    entities = table.query_entities(
        query_filter="PartitionKey eq @partition",
        parameters={"partition": BURGER_PARTITION},
    )
    updated_count = 0

    for entity in entities:
        ingredients = json.loads(entity.get("ingredients", "[]"))
        needs_review = not ingredients

        if entity.get("needsReview", False) == needs_review:
            continue

        try:
            table.update_entity(
                {
                    "PartitionKey": entity["PartitionKey"],
                    "RowKey": entity["RowKey"],
                    "needsReview": needs_review,
                },
                mode=UpdateMode.MERGE,
                etag=entity.metadata["etag"],
                match_condition=MatchConditions.IfNotModified,
            )
        except (ResourceModifiedError, ResourceNotFoundError):
            return make_response(
                {
                    "error": "A burger changed during validation. Run validation again.",
                    "updatedCount": updated_count,
                },
                409,
            )

        updated_count += 1

    event_logger.info(
    "Burger validation completed",
    extra={
        "microsoft.custom_event.name": "ValidationCompleted",
        "updatedCount": updated_count,
    },
    )

    return make_response(
        {
            "updatedCount": updated_count,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
        200,
    )