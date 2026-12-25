import importlib

from pydantic_encryption.adapters.base import BlindIndexAdapter, EncryptionAdapter
from pydantic_encryption.config import settings
from pydantic_encryption.types import BlindIndexMethod, EncryptionMethod

encryption_backends: dict[EncryptionMethod, type[EncryptionAdapter]] = {}
blind_index_backends: dict[BlindIndexMethod, type[BlindIndexAdapter]] = {}


def register_encryption_backend(method: EncryptionMethod, cls: type[EncryptionAdapter]) -> None:
    """Register the encryption adapter serving ``method``."""

    encryption_backends[method] = cls


def load_aws_adapter() -> type[EncryptionAdapter]:
    """Import the AWS KMS adapter, which needs the ``aws`` extra."""

    return importlib.import_module("pydantic_encryption.adapters.encryption.aws").AWSAdapter


def get_encryption_backend(method: EncryptionMethod) -> type[EncryptionAdapter]:
    """Return the encryption adapter serving ``method``."""

    if method in encryption_backends:
        return encryption_backends[method]

    if method is EncryptionMethod.AWS:
        return encryption_backends.setdefault(method, load_aws_adapter())

    raise ValueError(f"No encryption backend registered for {method!r}")


def configured_encryption_backend(method: EncryptionMethod | None = None) -> type[EncryptionAdapter]:
    """Return the adapter serving ``method``, or ENCRYPTION_METHOD, refusing when neither is set."""

    resolved = method or settings.ENCRYPTION_METHOD

    if resolved is None:
        raise ValueError("ENCRYPTION_METHOD must be set to encrypt or decrypt values.")

    return get_encryption_backend(resolved)


def register_blind_index_backend(method: BlindIndexMethod, cls: type[BlindIndexAdapter]) -> None:
    """Register the blind index adapter serving ``method``."""

    blind_index_backends[method] = cls


def get_blind_index_backend(method: BlindIndexMethod) -> type[BlindIndexAdapter]:
    """Return the blind index adapter serving ``method``."""

    if method in blind_index_backends:
        return blind_index_backends[method]

    raise ValueError(f"No blind index backend registered for {method!r}")
