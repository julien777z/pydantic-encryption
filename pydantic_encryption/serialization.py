import base64
from collections.abc import Awaitable
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from enum import StrEnum
from typing import Final
from uuid import UUID

EncryptableValue = str | bytes | bool | int | float | Decimal | UUID | date | datetime | time | timedelta

VERSION_PREFIX: Final[str] = "v1"


class TypePrefix(StrEnum):
    """Type prefixes for auto-detecting encrypted field types on decode."""

    STR = "str"
    BYTES = "bytes"
    BOOL = "bool"
    INT = "int"
    FLOAT = "float"
    DECIMAL = "decimal"
    UUID = "uuid"
    DATE = "date"
    DATETIME = "datetime"
    TIME = "time"
    TIMEDELTA = "timedelta"


def require_encryptable(value: object) -> EncryptableValue:
    """Return the value as one an encrypted cell can hold, refusing any other type."""

    if not isinstance(value, EncryptableValue):
        raise TypeError(f"An encrypted value cannot hold type {type(value).__name__!r}.")

    return value


def encode_value(value: object) -> str:
    """Serialize a Python value to a ``version:type:data`` string for encryption."""

    encryptable = require_encryptable(value)

    match encryptable:
        case datetime():
            type_data = f"{TypePrefix.DATETIME}:{encryptable.isoformat()}"
        case date():
            type_data = f"{TypePrefix.DATE}:{encryptable.isoformat()}"
        case time():
            if encryptable.tzinfo is not None and encryptable.utcoffset() is None:
                raise ValueError(
                    "A time whose zone has no fixed offset cannot be encrypted without losing it."
                )

            type_data = f"{TypePrefix.TIME}:{encryptable.isoformat()}"
        case timedelta():
            type_data = (
                f"{TypePrefix.TIMEDELTA}:{encryptable.days},{encryptable.seconds},{encryptable.microseconds}"
            )
        case bytes():
            type_data = f"{TypePrefix.BYTES}:{base64.b64encode(encryptable).decode('ascii')}"
        case bool():
            type_data = f"{TypePrefix.BOOL}:{str(encryptable).lower()}"
        case int():
            type_data = f"{TypePrefix.INT}:{int.__repr__(encryptable)}"
        case float():
            type_data = f"{TypePrefix.FLOAT}:{float.__repr__(encryptable)}"
        case Decimal():
            type_data = f"{TypePrefix.DECIMAL}:{Decimal.__str__(encryptable)}"
        case UUID():
            type_data = f"{TypePrefix.UUID}:{encryptable}"
        case str():
            type_data = f"{TypePrefix.STR}:{str.__str__(encryptable)}"

    return f"{VERSION_PREFIX}:{type_data}"


def decode_value(value: str) -> EncryptableValue:
    """Deserialize a decrypted ``version:type:data`` string back to its Python value."""

    version, _, remainder = value.partition(":")

    if version != VERSION_PREFIX:
        raise RuntimeError(f"Unknown version: the decrypted value does not start with {VERSION_PREFIX!r}.")

    type_prefix, _, data = remainder.partition(":")

    try:
        match type_prefix:
            case TypePrefix.DATETIME:
                return datetime.fromisoformat(data)
            case TypePrefix.DATE:
                return date.fromisoformat(data)
            case TypePrefix.TIME:
                return time.fromisoformat(data)
            case TypePrefix.TIMEDELTA:
                days, seconds, microseconds = (int(part) for part in data.split(","))

                return timedelta(days=days, seconds=seconds, microseconds=microseconds)
            case TypePrefix.BYTES:
                return base64.b64decode(data)
            case TypePrefix.BOOL:
                return data == "true"
            case TypePrefix.INT:
                return int(data)
            case TypePrefix.FLOAT:
                return float(data)
            case TypePrefix.DECIMAL:
                return Decimal(data)
            case TypePrefix.UUID:
                return UUID(data)
            case TypePrefix.STR:
                return data
            case _:
                raise RuntimeError("Unknown type: the decrypted value does not name a supported type.")
    except ValueError:
        raise ValueError(f"The decrypted value does not hold a valid {type_prefix}.") from None


async def async_decode_value(value: Awaitable[str]) -> EncryptableValue:
    """Await a decryption and deserialize its ``version:type:data`` plaintext back to its Python value."""

    return decode_value(await value)
