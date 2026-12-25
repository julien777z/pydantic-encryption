from pydantic import BaseModel, Field

__all__ = ["SealedCell"]


class SealedCell(BaseModel):
    """A mapped row's stored ciphertext and the context it opens under."""

    row: object = Field(repr=False)
    column_key: str
    ciphertext: bytes = Field(repr=False)
    context: bytes
