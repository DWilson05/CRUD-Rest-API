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

# Decorator to handle exceptions and return appropriate HTTP responses
def handle_exceptions(func_to_wrap):
    @functools.wraps(func_to_wrap)
    def wrapper(*args, **kwargs):
        try:
            return func_to_wrap(*args, **kwargs)
        except ValueError:
            logging.warning("Bad request payload error.")
            return make_response({"error": "Bad Request: Malformed or invalid JSON payload."}, 400)
        except Exception:
            logging.exception("Internal server error.")
            return make_response({"error": "Internal Server Error."}, 500)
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
        body = req.get_json()
        if not isinstance(body, dict) or "name" not in body or "price" not in body:
            return make_response({"error": "'name' and 'price' are required."}, 400)

        entity = {
            "PartitionKey": BURGER_PARTITION,
            "RowKey": str(uuid.uuid4()),
            "name": body["name"],
            "category": body.get("category", "Classic"),
            "price": float(body["price"]),
            "ingredients": json.dumps(body.get("ingredients", [])),
            "isSpicy": body.get("isSpicy", False),
        }
        table.create_entity(entity)
        return make_response(to_burger(entity), 201)

    if method == "GET" and not burger_id:
        entities = table.query_entities(
            query_filter="PartitionKey eq @partition",
            parameters={"partition": BURGER_PARTITION},
        )
        return make_response([to_burger(entity) for entity in entities])

    if not burger_id:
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
            body = req.get_json()
            if not isinstance(body, dict):
                return make_response({"error": "Expected a JSON object."}, 400)

            for field in ("name", "category", "isSpicy"):
                if field in body:
                    entity[field] = body[field]
            if "price" in body:
                entity["price"] = float(body["price"])
            if "ingredients" in body:
                entity["ingredients"] = json.dumps(body["ingredients"])

            table.update_entity(entity, mode=UpdateMode.MERGE, **version)
            return make_response(to_burger(entity))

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