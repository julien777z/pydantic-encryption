from polyfactory import Use
from polyfactory.factories.pydantic_factory import ModelFactory

from tests.models.records import SampleRecord

__all__ = ["SampleRecordFactory"]


class SampleRecordFactory(ModelFactory[SampleRecord]):
    """Factory for SampleRecord with random values for every field."""

    __model__ = SampleRecord

    payload = Use(ModelFactory.__faker__.binary, length=16)
