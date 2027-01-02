from datetime import date
from typing import Annotated, Final, Generic, NewType, Self, TypeVar

from pydantic import (
    MISSING,
)
from pydantic import BaseModel as PydanticBaseModel
from pydantic import (
    ConfigDict,
    Discriminator,
    Field,
    GetPydanticSchema,
    PlainSerializer,
    PlainValidator,
    RootModel,
    Tag,
    TypeAdapter,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError
from pydantic_core.core_schema import any_schema, no_info_after_validator_function
from typing_extensions import TypeAliasType

from pydantic_encryption import BaseModel, BlindIndex, BlindIndexMethod, Encrypted, Hashed

ExtraT = TypeVar("ExtraT")


def read_text(value: object) -> str:
    """Return text or the text bytes hold, refusing any other type."""

    if isinstance(value, bytes):
        return value.decode("latin-1")

    if not isinstance(value, str):
        raise ValueError("Expected text")

    return value


REPLACED_SCHEMA: Final[GetPydanticSchema] = GetPydanticSchema(
    lambda _source, _handler: no_info_after_validator_function(read_text, any_schema())
)


class PlainRecord(BaseModel):
    """Model holding no field to encrypt, hash or index."""

    name: str


class EncryptedRecord(BaseModel):
    """Model holding one encrypted text field."""

    secret: Annotated[str, Encrypted]


class ExtendedRecord(PlainRecord):
    """Subclass declaring a hashed and an encrypted field beside the plain field it inherits."""

    password: Annotated[str, Hashed]
    secret: Annotated[str, Encrypted]


class AgedRecord(EncryptedRecord):
    """Subclass adding an integer field beside the encrypted field it inherits."""

    age: int


class AnyEncryptedRecord(BaseModel):
    """Model holding one encrypted field of any type an encrypted value can hold."""

    data: Annotated[object, Encrypted]


class OptionalRecord(BaseModel):
    """Model whose encrypted and hashed fields may be left empty."""

    secret: Annotated[str, Encrypted] | None = None
    password: Annotated[str, Hashed] | None = None


class HashedRecord(BaseModel):
    """Model holding one hashed field."""

    password: Annotated[str, Hashed]


class IndexedRecord(BaseModel):
    """Model holding one HMAC-SHA256 blind-indexed field."""

    lookup_index: Annotated[str | bytes, BlindIndex(BlindIndexMethod.HMAC_SHA256)]


class OptionalIndexedRecord(BaseModel):
    """Model whose blind-indexed field may be left empty."""

    lookup_index: Annotated[str | bytes, BlindIndex(BlindIndexMethod.HMAC_SHA256)] | None = None


class MixedRecord(BaseModel):
    """Model holding a plain, an encrypted, a hashed and a blind-indexed field."""

    name: str
    secret: Annotated[str, Encrypted]
    password: Annotated[str, Hashed]
    lookup_index: Annotated[str | bytes, BlindIndex(BlindIndexMethod.HMAC_SHA256)]


class NestedRecord(BaseModel):
    """Model holding encrypted models directly and inside every container shape."""

    secret: Annotated[str, Encrypted]
    child: EncryptedRecord
    children: list[EncryptedRecord] = Field(default_factory=list)
    groups: list[list[EncryptedRecord]] = Field(default_factory=list)
    by_name: dict[str, EncryptedRecord] = Field(default_factory=dict)
    groups_by_name: dict[str, list[EncryptedRecord]] = Field(default_factory=dict)


class SharedSecretRecord(BaseModel):
    """Model declaring an encrypted field its subclasses inherit."""

    secret: Annotated[object, Encrypted]


class LeftSecretRecord(SharedSecretRecord):
    """Subclass inheriting the shared encrypted field."""


class RightSecretRecord(SharedSecretRecord):
    """Sibling subclass inheriting the same shared encrypted field."""


class GenericSecretRecord(BaseModel, Generic[ExtraT]):
    """Generic model declaring an encrypted field beside a field of its type parameter."""

    secret: Annotated[object, Encrypted]
    extra: ExtraT | None = None


class SampleRecord(BaseModel):
    """Faker-backed test sample covering encryption, hashing, and SA row fields."""

    id: int
    name: str
    label: str
    caption: str
    payload: bytes
    secret: Annotated[str | bytes, Encrypted]
    password: Annotated[str | bytes, Hashed]


class Argon2Record(BaseModel):
    """Model holding one Argon2 blind-indexed field."""

    lookup_index: Annotated[str | bytes, BlindIndex(BlindIndexMethod.ARGON2)]


class TextIndexedRecord(BaseModel):
    """Model holding one HMAC-SHA256 blind-indexed field declared as text alone."""

    lookup_index: Annotated[str, BlindIndex(BlindIndexMethod.HMAC_SHA256)]


class BareIndexRecord(BaseModel):
    """Model annotating a field with the BlindIndex class instead of an instance."""

    lookup_index: Annotated[str | bytes, BlindIndex]


class JoinedRecord(BaseModel):
    """Model holding one encrypted date field."""

    joined_on: Annotated[date, Encrypted]


class NormalizedSecretRecord(BaseModel):
    """Model limiting and normalizing the text it encrypts."""

    secret: Annotated[str, Encrypted] = Field(max_length=20)

    @field_validator("secret")
    @classmethod
    def normalize_secret(cls, value: str) -> str:
        """Return the text trimmed and in lower case, refusing text that is not printable."""

        if not value.isprintable():
            raise PydanticCustomError("unprintable", "Text must be printable")

        return value.strip().lower()


class StrictJoinedRecord(JoinedRecord):
    """Model validating its encrypted date strictly, on construction and on assignment."""

    model_config = ConfigDict(strict=True, validate_assignment=True)


class FrozenRecord(BaseModel):
    """Model whose instances are frozen and hold a field of every marker."""

    model_config = ConfigDict(frozen=True)

    secret: Annotated[str, Encrypted]
    password: Annotated[str, Hashed]
    lookup_index: Annotated[str, BlindIndex(BlindIndexMethod.HMAC_SHA256)]


class FrozenFieldsRecord(BaseModel):
    """Model whose every field is frozen, one for each marker."""

    secret: Annotated[str, Encrypted] = Field(frozen=True)
    password: Annotated[str, Hashed] = Field(frozen=True)
    lookup_index: Annotated[str, BlindIndex(BlindIndexMethod.HMAC_SHA256)] = Field(frozen=True)


class RootSecretRecord(BaseModel, RootModel[Annotated[str, Encrypted]]):
    """Model whose root value is encrypted."""


class LinkedRecord(EncryptedRecord):
    """Model holding a model that can hold it in turn."""

    source: "LinkSourceRecord | None" = None


class LinkSourceRecord(EncryptedRecord):
    """Model holding the model it is the source of."""

    target: LinkedRecord | None = None


class Base64Record(BaseModel, encryption_method="aws"):
    """Model sealing through AWS KMS and writing its processed bytes to JSON as base64."""

    model_config = ConfigDict(ser_json_bytes="base64")

    secret: Annotated[str, Encrypted]
    lookup_index: Annotated[str, BlindIndex(BlindIndexMethod.HMAC_SHA256)]


class LaterNamedRecord(BaseModel):
    """Model whose encrypted field names a type the module defines after it."""

    secret: "Annotated[LaterText, Encrypted]"


LaterText = str


class LaterReplacedRecord(BaseModel):
    """Model replacing the schema of an encrypted field whose type the module defines after it."""

    secret: "Annotated[LaterSecret, Encrypted, REPLACED_SCHEMA]"


LaterSecret = str

LATER_REPLACED_ADAPTER: Final[TypeAdapter[list[LaterReplacedRecord]]] = TypeAdapter(list[LaterReplacedRecord])


class LaterNamedParentRecord(BaseModel):
    """Model built while the model it holds still has an unresolved field."""

    children: list[LaterNamedRecord]


LATER_NAMED_ADAPTER: Final[TypeAdapter[list[LaterNamedRecord]]] = TypeAdapter(list[LaterNamedRecord])


class AliasedRecord(BaseModel):
    """Model whose field takes its marker from an alias that holds the model in turn."""

    secret: "SecretOrRecords"


SecretOrRecords = TypeAliasType("SecretOrRecords", Annotated[str, Encrypted] | list[AliasedRecord])

ALIAS_ADAPTER: Final[TypeAdapter[str | list[AliasedRecord]]] = TypeAdapter(SecretOrRecords)


class PlainValidatedRecord(BaseModel):
    """Model whose encrypted field is checked by a validator replacing its declared one."""

    secret: Annotated[str, Encrypted]

    @field_validator("secret", mode="plain")
    @classmethod
    def require_short_text(cls, value: object) -> str:
        """Return the value as text, refusing any other type and long text."""

        if not isinstance(value, str) or len(value) > 20:
            raise ValueError("Expected short text")

        return value


class ReplacedSchemaRecord(BaseModel):
    """Model replacing the schema of a field of every marker."""

    secret: Annotated[str, Encrypted, REPLACED_SCHEMA]
    password: Annotated[str, Hashed, REPLACED_SCHEMA]
    lookup_index: Annotated[str, BlindIndex(BlindIndexMethod.HMAC_SHA256), REPLACED_SCHEMA]


class UnmarkedValidatedRecord(BaseModel):
    """Model whose only field has a plain validator, a serializer and no marker."""

    name: Annotated[str, PlainValidator(str), PlainSerializer(str)]


class TaggedSecretRecord(BaseModel):
    """Model whose encrypted field picks between marked types with a function."""

    secret: Annotated[
        Annotated[str, Encrypted, Tag("text")] | Annotated[int, Encrypted, Tag("number")],
        Discriminator(lambda value: "number" if isinstance(value, int) else "text"),
    ]


class OmittableRecord(BaseModel):
    """Model whose encrypted field may be left out of it."""

    secret: Annotated[str, Encrypted] | MISSING = MISSING


QuotedSecret = TypeAliasType("QuotedSecret", "Annotated[str, Encrypted]")
NewSecret = NewType("NewSecret", Annotated[str, Encrypted])


class QuotedAliasRecord(BaseModel):
    """Model whose marker sits in an alias written as a string."""

    secret: QuotedSecret


class NewTypeRecord(BaseModel):
    """Model whose marker sits in the type a new type is made from."""

    secret: NewSecret


MarkedT = TypeVar("MarkedT", bound=Annotated[str, Encrypted])


class BoundedRecord(BaseModel, Generic[MarkedT]):
    """Generic model whose marker sits in the bound of its type parameter."""

    secret: MarkedT


class SerializedRecord(BaseModel):
    """Model declaring how the text it encrypts is serialized."""

    secret: Annotated[str, PlainSerializer(str.upper), Encrypted]


class RecursiveQuotedRecord(BaseModel):
    """Model whose marker sits in an alias written as a string that holds the model in turn."""

    secret: "QuotedSecretOrRecords"


QuotedSecretOrRecords = TypeAliasType(
    "QuotedSecretOrRecords", "Annotated[str, Encrypted] | list[RecursiveQuotedRecord]"
)

QUOTED_ADAPTER: Final[TypeAdapter[str | list[RecursiveQuotedRecord]]] = TypeAdapter(QuotedSecretOrRecords)


class DeclaredIndexRecord(BaseModel, blind_index_key="sample-model-index-key"):
    """Model declaring its own blind index key."""

    lookup_index: Annotated[str | bytes, BlindIndex(BlindIndexMethod.HMAC_SHA256)]


class PlainEnvelope(PydanticBaseModel):
    """Plain Pydantic model holding an encrypted one."""

    child: EncryptedRecord


class WrappingRecord(BaseModel):
    """Model reaching an encrypted model through a plain Pydantic one."""

    envelope: PlainEnvelope


class CopiedRecord(BaseModel):
    """Model whose validator returns a renamed shallow copy."""

    name: str
    secret: Annotated[str, Encrypted]

    @model_validator(mode="after")
    def rename_copy(self) -> Self:
        """Return a renamed copy in place of the validated model."""

        return self.model_copy(update={"name": "copied"})


class DeepCopiedRecord(BaseModel):
    """Model whose validator returns a deep copy."""

    secret: Annotated[str, Encrypted]

    @model_validator(mode="after")
    def replace_with_copy(self) -> Self:
        """Return a deep copy in place of the validated model."""

        return self.model_copy(deep=True)


class CopiedChildRecord(BaseModel):
    """Model holding children their validators replace with copies."""

    child: CopiedRecord
    deep_child: DeepCopiedRecord
