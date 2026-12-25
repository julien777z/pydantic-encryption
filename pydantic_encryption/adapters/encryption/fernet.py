import base64
from typing import Final

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pydantic_encryption.adapters.base import EncryptionAdapter, encode_text
from pydantic_encryption.adapters.registry import register_encryption_backend
from pydantic_encryption.config import settings
from pydantic_encryption.types import EncryptedValue, EncryptionMethod

FERNET_KEY_LENGTH: Final[int] = 32


def derive_context_key(root_key: str, associated_data: bytes) -> bytes:
    """Derive the Fernet key one context is sealed under, from a root key that is itself a Fernet key."""

    try:
        Fernet(root_key)
    except ValueError as exc:
        raise ValueError(
            "The Fernet root key, ENCRYPTION_KEY or a model's encryption_key, must be 32 url-safe "
            "base64-encoded bytes, as Fernet.generate_key() returns."
        ) from exc

    derived = HKDF(
        algorithm=SHA256(),
        length=FERNET_KEY_LENGTH,
        salt=None,
        info=associated_data,
    ).derive(base64.urlsafe_b64decode(root_key))

    return base64.urlsafe_b64encode(derived)


class FernetAdapter(EncryptionAdapter):
    """Adapter for Fernet encryption, sealing every context under its own derived key."""

    @classmethod
    def get_client(cls, key: str | None, associated_data: bytes) -> Fernet:
        """Return the Fernet client the given context seals under."""

        resolved = settings.ENCRYPTION_KEY if key is None else key

        if not resolved:
            raise ValueError("Fernet requires ENCRYPTION_KEY, or a model's encryption_key, to be set.")

        return Fernet(derive_context_key(resolved, associated_data))

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes | str | EncryptedValue,
        *,
        key: str | None = None,
        associated_data: bytes,
    ) -> EncryptedValue:
        """Encrypt plaintext under the key derived for its associated data."""

        if isinstance(plaintext, EncryptedValue):
            return plaintext

        client = cls.get_client(key, associated_data)

        return EncryptedValue(client.encrypt(encode_text(plaintext)))

    @classmethod
    def decrypt(
        cls,
        ciphertext: str | bytes | EncryptedValue,
        *,
        key: str | None = None,
        associated_data: bytes,
    ) -> str:
        """Decrypt ciphertext under the key derived for its associated data."""

        client = cls.get_client(key, associated_data)

        return client.decrypt(encode_text(ciphertext)).decode("utf-8")


register_encryption_backend(EncryptionMethod.FERNET, FernetAdapter)
