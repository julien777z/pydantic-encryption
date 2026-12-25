import asyncio
from collections import deque
from collections.abc import Iterable, Iterator
from typing import TypeVar

from sqlalchemy import inspect as sa_inspect
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstanceState
from sqlalchemy.orm.attributes import InstrumentedAttribute, instance_state
from sqlalchemy.orm.collections import collection_adapter

from pydantic_encryption.adapters.base import EncryptionAdapter
from pydantic_encryption.adapters.registry import configured_encryption_backend
from pydantic_encryption.context import derive_declared_context
from pydantic_encryption.integrations.sqlalchemy.encryption import (
    SQLAlchemyEncryptedValue,
    encrypted_column_type,
)
from pydantic_encryption.integrations.sqlalchemy.state import (
    PENDING_DECRYPT_KEY,
    PendingBucket,
    held_rows,
    read_raw_cell,
    set_decrypted,
)
from pydantic_encryption.models.sealed_cell import SealedCell
from pydantic_encryption.serialization import EncryptableValue, async_decode_value, decode_value
from pydantic_encryption.types import EncryptedValue

ValueT = TypeVar("ValueT")


def column_key(column: InstrumentedAttribute[object] | str) -> str:
    """Return the column key for an InstrumentedAttribute or string column name."""

    return column if isinstance(column, str) else column.key


def collect_sealed_cells(rows: Iterable[object], column_keys: Iterable[str]) -> list[SealedCell]:
    """Return every encrypted cell the rows hold in the named columns, refusing a name no row maps."""

    rows = list(rows)
    mappers = {type(row): instance_state(row).mapper for row in rows}
    cells: list[SealedCell] = []

    for key in column_keys:
        if mappers and not any(key in mapper.columns for mapper in mappers.values()):
            names = ", ".join(sorted(row_class.__name__ for row_class in mappers))

            raise ValueError(f"No column named {key!r} is mapped on {names}.")

        for row in rows:
            value = read_raw_cell(row, key)

            if isinstance(value, EncryptedValue):
                column_type = encrypted_column_type(mappers[type(row)].columns[key])
                cells.append(
                    SealedCell(
                        row=row, column_key=key, ciphertext=bytes(value), context=column_type.context_for(row)
                    )
                )

    return cells


async def open_ciphertexts(
    backend: type[EncryptionAdapter], ciphertexts: Iterable[tuple[bytes, bytes]]
) -> list[EncryptableValue | BaseException]:
    """Open every ``(ciphertext, context)`` pair concurrently, each to its value or the exception it raised."""

    return await asyncio.gather(
        *(
            async_decode_value(backend.async_decrypt(ciphertext, associated_data=context))
            for ciphertext, context in ciphertexts
        ),
        return_exceptions=True,
    )


def open_ciphertexts_sync(
    backend: type[EncryptionAdapter], ciphertexts: Iterable[tuple[bytes, bytes]]
) -> Iterator[EncryptableValue | Exception]:
    """Open every ``(ciphertext, context)`` pair in turn, yielding each one's value or the exception it raised."""

    for ciphertext, context in ciphertexts:
        try:
            opened: EncryptableValue | Exception = decode_value(
                backend.decrypt(ciphertext, associated_data=context)
            )
        except Exception as exc:
            opened = exc

        yield opened


def write_back(
    cells: Iterable[SealedCell], results: Iterable[EncryptableValue | BaseException]
) -> list[tuple[object, Exception]]:
    """Write every opened cell back onto its row, then raise an interruption or return the failures."""

    failures: list[tuple[object, Exception]] = []
    interruption: BaseException | None = None

    for cell, result in zip(cells, results, strict=True):
        if isinstance(result, Exception):
            failures.append((cell.row, result))
        elif isinstance(result, BaseException):
            interruption = interruption or result
        else:
            set_decrypted(cell.row, cell.column_key, result)

    if interruption is not None:
        raise interruption

    return failures


async def open_cells(cells: list[SealedCell]) -> list[tuple[object, Exception]]:
    """Open every cell concurrently, returning the ones that failed."""

    backend = configured_encryption_backend()

    return write_back(
        cells, await open_ciphertexts(backend, ((cell.ciphertext, cell.context) for cell in cells))
    )


def raise_failures(failures: Iterable[Exception]) -> None:
    """Raise every cell that failed to open as one group, once the cells that opened are written back."""

    errors = list(failures)

    if errors:
        raise ExceptionGroup("Some encrypted cells could not be opened.", errors)


async def open_rows(
    rows: Iterable[object], *columns: InstrumentedAttribute[object] | str
) -> list[tuple[object, Exception]]:
    """Decrypt the given columns across every row concurrently, returning the cells that failed."""

    return await open_cells(collect_sealed_cells(rows, (column_key(column) for column in columns)))


def open_rows_sync(
    rows: Iterable[object], *columns: InstrumentedAttribute[object] | str
) -> list[tuple[object, Exception]]:
    """Decrypt the given columns across every row in turn, returning the cells that failed."""

    cells = collect_sealed_cells(rows, (column_key(column) for column in columns))
    backend = configured_encryption_backend()

    return write_back(
        cells, open_ciphertexts_sync(backend, ((cell.ciphertext, cell.context) for cell in cells))
    )


async def decrypt_rows(rows: Iterable[object], *columns: InstrumentedAttribute[object] | str) -> None:
    """Decrypt the given columns across every row concurrently, raising every cell that failed."""

    raise_failures(exc for _, exc in await open_rows(rows, *columns))


def resolve_context(context: InstrumentedAttribute[object] | str) -> bytes:
    """Return the context a column binds to, or the one a name binds to as the column type's declared name."""

    if isinstance(context, InstrumentedAttribute):
        return encrypted_column_type(context.property.columns[0]).bound_context()

    return derive_declared_context(context)


async def decrypt_values(
    values: Iterable[ValueT], *, context: InstrumentedAttribute[object] | str
) -> list[ValueT | EncryptableValue]:
    """Decrypt a flat iterable of ciphertexts from one column, preserving other positions as-is."""

    opened: list[ValueT | EncryptableValue] = list(values)
    sealed = {index: bytes(value) for index, value in enumerate(opened) if isinstance(value, EncryptedValue)}

    if not sealed:
        return opened

    backend = configured_encryption_backend()
    associated_data = resolve_context(context)
    results = await open_ciphertexts(
        backend, ((ciphertext, associated_data) for ciphertext in sealed.values())
    )

    failures: list[Exception] = []

    for index, result in zip(sealed, results, strict=True):
        if isinstance(result, Exception):
            failures.append(result)
        elif isinstance(result, BaseException):
            raise result
        else:
            opened[index] = result

    raise_failures(failures)

    return opened


def loaded_relatives(state: InstanceState[object]) -> Iterator[object]:
    """Yield the entities a row's loaded relationships hold."""

    for relationship in state.mapper.relationships:
        related = state.dict.get(relationship.key)

        if related is None:
            continue

        if relationship.uselist:
            yield from collection_adapter(related)
        else:
            yield related


def collect_deferred_cells(entities: object | Iterable[object] | None) -> list[SealedCell]:
    """Return every deferred cell still sealed on the entities and their loaded relationships."""

    if isinstance(entities, Iterable) and not isinstance(entities, (str, bytes, bytearray)):
        remaining = deque(entities)
    else:
        remaining = deque([entities])

    cells: list[SealedCell] = []
    visited: set[int] = set()

    while remaining:
        entity = remaining.popleft()
        state = sa_inspect(entity, raiseerr=False)

        if not isinstance(state, InstanceState) or id(entity) in visited:
            continue

        visited.add(id(entity))

        deferred_keys = [
            key
            for key, column in state.mapper.columns.items()
            if isinstance(column.type, SQLAlchemyEncryptedValue) and column.type.deferred
        ]

        cells.extend(collect_sealed_cells([entity], deferred_keys))

        remaining.extend(loaded_relatives(state))

    return cells


async def bulk_decrypt_entities(entities: object | Iterable[object] | None) -> None:
    """Decrypt every deferred encrypted column on the given entities and loaded relationships."""

    cells = collect_deferred_cells(entities)

    if cells:
        raise_failures(exc for _, exc in await open_cells(cells))


def pop_pending_rows(session: AsyncSession) -> list[object]:
    """Remove this session's pending-decrypt bucket and flatten it into the rows the session still holds."""

    pending: PendingBucket = session.info.pop(PENDING_DECRYPT_KEY, None) or {}

    return held_rows(session, (state for states in pending.values() for state in states))


async def decrypt_pending_fields(session: AsyncSession) -> None:
    """Force-decrypt every encrypted column on every instance bucketed in this session."""

    await bulk_decrypt_entities(pop_pending_rows(session))


async def finalize_sqlalchemy_session(session: AsyncSession) -> None:
    """Commit to release the pooled connection, then run the captured pending decrypt batch."""

    rows = pop_pending_rows(session)

    if session.in_transaction():
        await session.commit()

    await bulk_decrypt_entities(rows)


__all__ = [
    "bulk_decrypt_entities",
    "collect_deferred_cells",
    "decrypt_pending_fields",
    "decrypt_rows",
    "decrypt_values",
    "finalize_sqlalchemy_session",
    "open_rows",
    "open_rows_sync",
]
