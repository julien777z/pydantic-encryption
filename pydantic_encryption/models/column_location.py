from pydantic import BaseModel, ConfigDict

from pydantic_encryption.context import derive_column_context

__all__ = ["ColumnLocation"]


class ColumnLocation(BaseModel):
    """A column's schema, table and name, as an encrypted column was sealed under them."""

    model_config = ConfigDict(frozen=True)

    table: str
    column: str
    schema_name: str | None = None

    def context(self) -> bytes:
        """Return the context a column at this location derives, so a moved column keeps reading it."""

        return derive_column_context(self.table, self.column, schema=self.schema_name)
