from polyfactory.factories.pydantic_factory import ModelFactory

from tests.models.records import SampleRecord

__all__ = ["SampleRecordFactory"]


class SampleRecordFactory(ModelFactory[SampleRecord]):
    """Factory for SampleRecord with faker-backed values for every field."""

    __model__ = SampleRecord

    @classmethod
    def label(cls) -> str:
        """Return one random word."""

        return cls.__faker__.word()

    @classmethod
    def caption(cls) -> str:
        """Return a short random sentence."""

        return cls.__faker__.sentence(nb_words=3)

    @classmethod
    def payload(cls) -> bytes:
        """Return random bytes."""

        return cls.__faker__.binary(length=16)

    @classmethod
    def secret(cls) -> str:
        """Return a random sentence."""

        return cls.__faker__.sentence()

    @classmethod
    def password(cls) -> str:
        """Return a random password."""

        return cls.__faker__.password()
