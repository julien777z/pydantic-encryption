from collections.abc import Iterator

from pydantic import GetCoreSchemaHandler
from pydantic_core.core_schema import CoreSchema

from pydantic_encryption.models.schema_marker import SchemaMarker
from pydantic_encryption.types import PROCESSED_TYPES_KEY

__all__ = ["schema_markers"]


def wrapped_schemas(schema: CoreSchema, handler: GetCoreSchemaHandler) -> list[CoreSchema]:
    """Return the schemas that validate the same value as a schema, refusing one that hides them."""

    if schema["type"] == "definition-ref":
        return [handler.resolve_ref_schema(schema)]

    if (
        schema["type"] == "default"
        or schema["type"] == "nullable"
        or schema["type"] == "function-before"
        or schema["type"] == "function-wrap"
        or schema["type"] == "function-after"
    ):
        return [schema["schema"]]

    if schema["type"] == "missing-sentinel" or schema["type"] == "json":
        return [schema["schema"]] if "schema" in schema else []

    if schema["type"] == "union":
        return [choice[0] if isinstance(choice, tuple) else choice for choice in schema["choices"]]

    if schema["type"] == "tagged-union":
        return list(schema["choices"].values())

    if schema["type"] == "chain":
        return schema["steps"]

    if schema["type"] == "json-or-python":
        return [schema["json_schema"], schema["python_schema"]]

    if schema["type"] == "lax-or-strict":
        return [schema["lax_schema"], schema["strict_schema"]]

    if schema["type"] == "function-plain":
        serialization = schema.get("serialization")

        if serialization is None or serialization["type"] != "function-wrap" or "schema" not in serialization:
            raise LookupError("A plain validator's schema does not name the schema it replaces.")

        return [serialization["schema"]]

    return []


def item_schemas(schema: CoreSchema) -> list[CoreSchema]:
    """Return the schemas of the items a container holds."""

    if (
        schema["type"] == "list"
        or schema["type"] == "set"
        or schema["type"] == "frozenset"
        or schema["type"] == "generator"
        or schema["type"] == "deque"
    ):
        return [schema["items_schema"]] if "items_schema" in schema else []

    if schema["type"] == "tuple":
        return schema["items_schema"]

    if schema["type"] == "dict" or schema["type"] == "ordered-dict" or schema["type"] == "frozendict":
        return [item for item in (schema.get("keys_schema"), schema.get("values_schema")) if item is not None]

    if schema["type"] == "counter":
        return [schema["keys_schema"]] if "keys_schema" in schema else []

    return []


def schema_markers(
    schema: CoreSchema,
    handler: GetCoreSchemaHandler,
    in_container: bool = False,
    seen: frozenset[tuple[str, bool]] = frozenset(),
) -> Iterator[SchemaMarker]:
    """Yield each marker in a field's schema, with no processed type where the schema cannot be read."""

    for processed_type in (schema.get("metadata") or {}).get(PROCESSED_TYPES_KEY, ()):
        yield SchemaMarker(processed_type=processed_type, in_container=in_container)

    if schema["type"] == "definition-ref":
        visit = (schema["schema_ref"], in_container)

        if visit in seen:
            return

        seen |= {visit}

    try:
        wrapped = wrapped_schemas(schema, handler)
    except LookupError:
        yield SchemaMarker(processed_type=None, in_container=in_container)

        return

    for inner_schema in wrapped:
        yield from schema_markers(inner_schema, handler, in_container, seen)

    for item_schema in item_schemas(schema):
        yield from schema_markers(item_schema, handler, True, seen)
