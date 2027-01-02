from pydantic import BaseModel, ConfigDict

from pydantic_encryption.types import TaggedBytes


class SchemaMarker(BaseModel):
    """A marker in a field's schema, and whether it sits on a container's items."""

    model_config = ConfigDict(frozen=True)

    processed_type: type[TaggedBytes] | None
    in_container: bool
