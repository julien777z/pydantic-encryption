import asyncio
from typing import ClassVar

from argon2 import PasswordHasher

from pydantic_encryption.types import HashedValue


class Argon2Adapter:
    """Adapter for Argon2 hashing."""

    hasher: ClassVar[PasswordHasher] = PasswordHasher()

    @classmethod
    def hash(cls, value: str | bytes | HashedValue) -> HashedValue:
        """Hash data using Argon2."""

        if isinstance(value, HashedValue):
            return value

        return HashedValue(cls.hasher.hash(value))

    @classmethod
    async def async_hash(cls, value: str | bytes | HashedValue) -> HashedValue:
        """Hash data using Argon2 on a worker thread."""

        return await asyncio.to_thread(cls.hash, value)
