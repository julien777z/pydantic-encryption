from collections.abc import Sequence
from typing import Self, overload

from sqlalchemy import Column, Table
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.engine import Dialect
from sqlalchemy.sql.base import SchemaEventTarget
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.types import ARRAY, TypeEngine

from pydantic_encryption.adapters.registry import configured_encryption_backend
from pydantic_encryption.context import append_row_key, derive_column_context, derive_declared_context
from pydantic_encryption.integrations.sqlalchemy.async_bridge import run_async_or_sync
from pydantic_encryption.integrations.sqlalchemy.binary import BinaryColumnType, BinaryStorage, ColumnValueT
from pydantic_encryption.integrations.sqlalchemy.state import sealed_row_key
from pydantic_encryption.models.column_location import ColumnLocation
from pydantic_encryption.serialization import (
    EncryptableValue,
    decode_value,
    encode_value,
)
from pydantic_encryption.types import EncryptedValue


class ContextBoundType(BinaryColumnType[ColumnValueT]):
    """Column type that binds its ciphertexts to the table and column it is attached to."""

    def __init__(
        self,
        context: str | bytes | None = None,
        *args: object,
        sealed_at: ColumnLocation | None = None,
        **kwargs: object,
    ) -> None:
        """Declare the context, or leave it to the column this type is attached to."""

        super().__init__(*args, **kwargs)

        if context is not None and sealed_at is not None:
            raise ValueError(
                "Declare either a context name or the location the column was sealed at, not both: "
                "each names the one context its ciphertexts bind to."
            )

        self.declared_context: bytes | None = None

        if context is not None:
            self.declared_context = derive_declared_context(context)
        elif sealed_at is not None:
            self.declared_context = sealed_at.context()

        self.context: bytes | None = self.declared_context
        self.bound_column: str | None = None

    def _set_parent(self, parent: SchemaEventTarget, outer: bool = False, **kw: object) -> None:
        """Wait for the column this type is attached to to join its table."""

        super()._set_parent(parent, outer=outer, **kw)

        assert isinstance(parent, Column)
        parent._on_table_attach(self.bind_table)

    def bind_table(self, column: Column[ColumnValueT], table: Table) -> None:
        """Derive the context from the column this type is attached to, unless one was declared or located."""

        attached = f"{table.fullname}.{column.name}"

        if self.bound_column is not None and self.bound_column != attached:
            raise ValueError(
                f"This encrypted type is already bound to {self.bound_column}, and one type binds one "
                f"column: attaching it to {attached} as well would rebind what {self.bound_column} "
                "already wrote. Give each column a type of its own."
            )

        self.bound_column = attached

        if self.declared_context is None:
            self.context = derive_column_context(table.name, column.name, schema=table.schema)
            self.__dict__.pop("_static_cache_key", None)

    def copy(self, **kw: object) -> Self:
        """Copy this type unbound, so the column it lands on derives a context of its own."""

        duplicate = super().copy(**kw)
        duplicate.bound_column = None
        duplicate.__dict__.pop("_static_cache_key", None)

        return duplicate

    def column_context(self) -> bytes:
        """Return the context naming the column itself, which a row-bound cell extends."""

        if self.context is None:
            raise ValueError(
                "This encrypted type is attached to no column, so it can derive no context. "
                "Pass one explicitly to bind its ciphertexts."
            )

        return self.context

    def bound_context(self) -> bytes:
        """Return the context every cell of this column binds its ciphertext to."""

        return self.column_context()

    def context_for(self, row: object) -> bytes:
        """Return the context the given row's stored cell in this column is sealed under."""

        return self.bound_context()


class SQLAlchemyEncryptedValue(ContextBoundType[EncryptableValue]):
    """SQLAlchemy column type that encrypts on write and decrypts on read, binding cells to ``context``."""

    cache_ok: bool | None = True

    def __init__(
        self,
        context: str | bytes | None = None,
        row_bound: bool = False,
        deferred: bool = False,
        *args: object,
        sealed_at: ColumnLocation | None = None,
        **kwargs: object,
    ) -> None:
        """Declare the context, whether each row binds its own, and whether values load still sealed."""

        if row_bound and sealed_at is not None and not sealed_at.schema_name:
            raise ValueError(
                f"Column {sealed_at.table}.{sealed_at.column} binds each row separately, but the location it "
                "was sealed at names no schema, so a row's context could read the same as a column's or "
                "another row's in a table that names one. Name the schema it was sealed under."
            )

        super().__init__(context, *args, sealed_at=sealed_at, **kwargs)
        self.row_bound: bool = row_bound
        self.deferred: bool = deferred

    def bind_table(self, column: Column[EncryptableValue], table: Table) -> None:
        """Bind the column, refusing row binding on a table whose rows could read like another location."""

        if self.row_bound and not table.schema:
            raise ValueError(
                f"Column {table.name}.{column.name} binds each row separately, but its table names no "
                "schema, so a row's context could read the same as a column's or another row's in a "
                "table that names one. Give the table a schema."
            )

        super().bind_table(column, table)

    def bound_context(self) -> bytes:
        """Return the context every cell of this column binds to, refusing where each row binds its own."""

        if self.row_bound:
            raise ValueError(
                "This column binds each row separately, and no row is in scope here. "
                "Mix DeferredDecryptMixin into the mapped class so reads and writes carry the row."
            )

        return super().bound_context()

    def cell_context(self, *row_key: str) -> bytes:
        """Return the context the named row's cell in this column binds its ciphertext to."""

        if not self.row_bound:
            raise ValueError(
                "This column binds every row to one context, so no row names a cell here. "
                "Declare the column with row_bound=True to bind each row separately."
            )

        return append_row_key(self.column_context(), *row_key)

    def context_for(self, row: object) -> bytes:
        """Return the context the given row's stored cell is sealed under, its own row's where row-bound."""

        if self.row_bound:
            return self.cell_context(*sealed_row_key(sa_inspect(type(row), raiseerr=True), row))

        return self.bound_context()

    @overload
    def encrypt_cell(self, value: None, *, context: bytes | None = None) -> None: ...

    @overload
    def encrypt_cell(self, value: EncryptableValue, *, context: bytes | None = None) -> EncryptedValue: ...

    def encrypt_cell(
        self, value: EncryptableValue | None, *, context: bytes | None = None
    ) -> EncryptedValue | None:
        """Encode + encrypt a single value, passing pre-encrypted values through."""

        if value is None:
            return None
        if isinstance(value, EncryptedValue):
            return value

        backend = configured_encryption_backend()

        return run_async_or_sync(
            backend.async_encrypt,
            backend.encrypt,
            encode_value(value),
            associated_data=context if context is not None else self.bound_context(),
        )

    @overload
    def decrypt_cell(self, value: str | bytes, *, context: bytes | None = None) -> str: ...

    @overload
    def decrypt_cell(self, value: None, *, context: bytes | None = None) -> None: ...

    def decrypt_cell(self, value: str | bytes | None, *, context: bytes | None = None) -> str | None:
        """Decrypt a single ciphertext; callers are responsible for decoding."""

        if value is None:
            return None

        backend = configured_encryption_backend()

        return run_async_or_sync(
            backend.async_decrypt,
            backend.decrypt,
            value,
            associated_data=context if context is not None else self.bound_context(),
        )

    def process_bind_param(self, value: EncryptableValue | None, dialect: Dialect) -> bytes | None:
        """Encrypt a value before binding it to the database."""

        return self.encrypt_cell(value)

    def process_result_value(self, value: str | bytes | None, dialect: Dialect) -> EncryptableValue | None:
        """Decrypt a value after retrieving it from the database."""

        if value is None:
            return None

        if self.deferred:
            return EncryptedValue(value)

        return decode_value(self.decrypt_cell(value))


class SQLAlchemyPGEncryptedArray(ContextBoundType[list[EncryptableValue | None]]):
    """SQLAlchemy column type that encrypts each element of a PostgreSQL array under ``context``."""

    cache_ok: bool | None = True
    impl: TypeEngine[Sequence[bytes]] | type[TypeEngine[Sequence[bytes]]] = ARRAY(BinaryStorage())

    def __init__(
        self, context: str | bytes | None = None, *, sealed_at: ColumnLocation | None = None
    ) -> None:
        """Declare the context every element binds to."""

        super().__init__(context, sealed_at=sealed_at)
        self.element_type: SQLAlchemyEncryptedValue = SQLAlchemyEncryptedValue(context, sealed_at=sealed_at)

    def bind_table(self, column: Column[list[EncryptableValue | None]], table: Table) -> None:
        """Bind every element of this array to the context the column itself is bound to."""

        super().bind_table(column, table)
        self.element_type.context = self.context

    def copy(self, **kw: object) -> Self:
        """Copy this type with an element type of its own, so each column derives its own context."""

        duplicate = super().copy(**kw)
        duplicate.element_type = self.element_type.copy()

        return duplicate

    def process_bind_param(
        self, value: list[EncryptableValue | None] | None, dialect: Dialect
    ) -> list[EncryptedValue | None] | None:
        """Encrypt each element before binding to the database."""

        if value is None:
            return None

        return [self.element_type.encrypt_cell(element) for element in value]

    def process_result_value(
        self, value: list[bytes | None] | None, dialect: Dialect
    ) -> list[EncryptableValue | None] | None:
        """Decrypt each element after retrieving the array from the database."""

        if value is None:
            return None

        return [
            None if element is None else decode_value(self.element_type.decrypt_cell(element))
            for element in value
        ]


def encrypted_column_type(column: ColumnElement[object]) -> ContextBoundType[object]:
    """Return the encrypted type of a column, refusing a column that does not encrypt its values."""

    column_type = column.type

    if not isinstance(column_type, ContextBoundType):
        raise ValueError(f"Column {column.key!r} does not encrypt its values, so it binds no context.")

    return column_type
