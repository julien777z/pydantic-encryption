import asyncio
import base64
import json
import subprocess
import sys
import warnings
from collections import Counter, OrderedDict, deque
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from typing import Annotated, Final
from unittest.mock import Mock
from uuid import uuid4

import pytest
from cryptography.fernet import InvalidToken
from pydantic import (
    GetPydanticSchema,
    PlainValidator,
    SkipValidation,
    TypeAdapter,
    ValidateAs,
    ValidationError,
)
from pydantic_core.core_schema import custom_error_schema
from pydantic_super_model import AnnotatedFieldInfo
from pytest import MarkDecorator

from pydantic_encryption import BaseModel, BlindIndex, BlindIndexMethod, Encrypted, Hashed
from pydantic_encryption.adapters.blind_index.hmac_sha256 import HMACSHA256Adapter
from pydantic_encryption.adapters.encryption.fernet import FernetAdapter
from pydantic_encryption.config import settings
from pydantic_encryption.context import derive_field_context
from pydantic_encryption.serialization import decode_value
from pydantic_encryption.types import BlindIndexValue, EncryptedValue, HashedValue
from tests.models.kms import FakeSyncKMSClient
from tests.models.records import (
    ALIAS_ADAPTER,
    LATER_NAMED_ADAPTER,
    LATER_REPLACED_ADAPTER,
    QUOTED_ADAPTER,
    AgedRecord,
    AnyEncryptedRecord,
    Argon2Record,
    BareIndexRecord,
    Base64Record,
    BoundedRecord,
    CopiedChildRecord,
    DeclaredIndexRecord,
    EncryptedRecord,
    ExtendedRecord,
    FrozenFieldsRecord,
    FrozenRecord,
    GenericSecretRecord,
    HashedRecord,
    IndexedRecord,
    JoinedRecord,
    LaterNamedParentRecord,
    LeftSecretRecord,
    LinkedRecord,
    MixedRecord,
    NestedRecord,
    NewSecret,
    NewTypeRecord,
    NormalizedSecretRecord,
    OmittableRecord,
    OptionalIndexedRecord,
    OptionalRecord,
    PlainRecord,
    PlainValidatedRecord,
    QuotedAliasRecord,
    QuotedSecret,
    ReplacedSchemaRecord,
    RightSecretRecord,
    RootSecretRecord,
    SampleRecord,
    SerializedRecord,
    SharedSecretRecord,
    StrictJoinedRecord,
    TaggedSecretRecord,
    TextIndexedRecord,
    UnmarkedValidatedRecord,
    WrappingRecord,
)
from tests.unit.utils import ASYNC_PATHS, NO_SQLALCHEMY_SCRIPT, build, decrypt, deferred_crypto

LATER_NAMED_HOLDERS: Final[MarkDecorator] = pytest.mark.parametrize(
    ("holder", "held"),
    [
        (LATER_NAMED_ADAPTER, '[{"secret": %s}]'),
        (TypeAdapter(LaterNamedParentRecord), '{"children": [{"secret": %s}]}'),
        (ALIAS_ADAPTER, '[{"secret": %s}]'),
        (LATER_REPLACED_ADAPTER, '[{"secret": %s}]'),
    ],
    ids=["adapter", "parent", "alias", "replaced-schema"],
)


class TestSecureModel:
    """Test how a model encrypts, hashes, blind-indexes and decrypts its annotated fields."""

    @ASYNC_PATHS
    async def test_annotated_fields_processed(self, asynchronous: bool, sample: SampleRecord):
        """Test that construction encrypts, hashes and indexes annotated fields but not plain ones."""

        record = await build(
            MixedRecord,
            asynchronous,
            name=sample.label,
            secret=sample.caption,
            password=sample.caption,
            lookup_index=sample.name,
        )

        assert record.name == sample.label
        assert isinstance(record.secret, EncryptedValue)
        assert isinstance(record.password, HashedValue)
        assert record.password.startswith(b"$argon2")
        assert isinstance(record.lookup_index, BlindIndexValue)

    async def test_sync_construction_seals_after_async_init(self):
        """Test that async construction leaves later sync construction sealing as before."""

        await EncryptedRecord.async_init(secret="secret data")

        assert isinstance(EncryptedRecord(secret="secret data").secret, EncryptedValue)

    @ASYNC_PATHS
    @pytest.mark.parametrize(
        "value",
        [
            "",
            "   ",
            "secret data",
            "日本語 🔐 العربية",
            "x" * 10000,
            b"secret bytes",
            True,
            42,
            3.5,
            Decimal("12.34"),
            uuid4(),
            date(1990, 5, 4),
            datetime(2026, 1, 2, 3, 4, 5),
            time(13, 30),
            timedelta(days=2, seconds=3),
        ],
        ids=[
            "empty",
            "whitespace",
            "str",
            "unicode",
            "long",
            "bytes",
            "bool",
            "int",
            "float",
            "decimal",
            "uuid",
            "date",
            "datetime",
            "time",
            "timedelta",
        ],
    )
    async def test_round_trip_preserves_type(self, asynchronous: bool, value: object):
        """Test that a field decrypts back to the value it held, of exactly its type."""

        record = await build(AnyEncryptedRecord, asynchronous, data=value)

        assert isinstance(record.data, EncryptedValue)
        assert await decrypt(record, asynchronous) is record
        assert record.data == value
        assert type(record.data) is type(value)

    @ASYNC_PATHS
    async def test_unencrypted_model_decrypts_to_self(self, asynchronous: bool):
        """Test that decrypting a model with no encrypted field changes nothing and returns it."""

        record = await build(PlainRecord, asynchronous, name="sample name")

        assert await decrypt(record, asynchronous) is record
        assert record.name == "sample name"

    @ASYNC_PATHS
    async def test_empty_optional_fields_stay_empty(self, asynchronous: bool):
        """Test that optional fields left empty, or set to None, are neither encrypted nor hashed."""

        assert (await build(OptionalRecord, asynchronous)).model_dump() == {"secret": None, "password": None}
        assert (await build(OptionalRecord, asynchronous, password=None)).password is None

    @ASYNC_PATHS
    async def test_nested_models_processed(self, asynchronous: bool):
        """Test that models held directly or inside any container have their own fields encrypted."""

        record = await build(
            NestedRecord,
            asynchronous,
            secret="secret data",
            child={"secret": "child secret"},
            children=[{"secret": "first"}],
            groups=[[{"secret": "first"}], [{"secret": "second"}]],
            by_name={"first": {"secret": "first"}},
            groups_by_name={"first": [{"secret": "first"}, {"secret": "second"}]},
        )
        children = [
            record.child,
            *record.children,
            *(child for group in record.groups for child in group),
            *record.by_name.values(),
            *(child for group in record.groups_by_name.values() for child in group),
        ]

        assert isinstance(record.secret, EncryptedValue)
        assert len(children) == 7
        assert all(isinstance(child.secret, EncryptedValue) for child in children)

    @ASYNC_PATHS
    async def test_model_inside_plain_model_processed(self, asynchronous: bool):
        """Test that a model held by a plain Pydantic model has its fields encrypted."""

        record = await build(WrappingRecord, asynchronous, envelope={"child": {"secret": "child secret"}})

        assert isinstance(record.envelope.child.secret, EncryptedValue)

    @ASYNC_PATHS
    async def test_copy_returned_by_validator_processed(self, asynchronous: bool):
        """Test that a copy a nested model's validator returns, shallow or deep, is encrypted."""

        record = await build(
            CopiedChildRecord,
            asynchronous,
            child={"name": "sample", "secret": "child secret"},
            deep_child={"secret": "child secret"},
        )

        assert record.child.name == "copied"
        assert isinstance(record.child.secret, EncryptedValue)
        assert isinstance(record.deep_child.secret, EncryptedValue)

    @ASYNC_PATHS
    async def test_decrypted_child_kept_as_given(self, asynchronous: bool):
        """Test that a child decrypted before it is given to a parent stays as it was given."""

        child = EncryptedRecord(secret="child secret").decrypt_data()

        record = await build(NestedRecord, asynchronous, secret="secret data", child=child)

        assert record.child.secret == "child secret"

    async def test_constructed_child_kept_sealed(self):
        """Test that a child model sealed before its parent's async construction is not sealed again."""

        child = EncryptedRecord(secret="child secret")
        sealed = child.secret

        record = await NestedRecord.async_init(secret="secret data", child=child)

        assert record.child.secret == sealed
        assert (await record.child.async_decrypt_data()).secret == "child secret"

    @ASYNC_PATHS
    async def test_ciphertext_kept_as_given(self, asynchronous: bool):
        """Test that a field given an existing ciphertext keeps it rather than sealing it again."""

        sealed = AnyEncryptedRecord(data="secret data").data

        record = await build(AnyEncryptedRecord, asynchronous, data=sealed)

        assert record.data == sealed
        assert (await decrypt(record, asynchronous)).data == "secret data"

    @ASYNC_PATHS
    @pytest.mark.parametrize(
        ("record", "data"),
        [
            (EncryptedRecord, {"secret": "secret data"}),
            (OptionalRecord, {"secret": "secret data", "password": "secret data"}),
            (JoinedRecord, {"joined_on": date(1990, 5, 4)}),
            (StrictJoinedRecord, {"joined_on": date(1990, 5, 4)}),
            (NormalizedSecretRecord, {"secret": "secret data"}),
            (TextIndexedRecord, {"lookup_index": "sample"}),
            (NestedRecord, {"secret": "secret data", "child": {"secret": "child secret"}}),
            (LinkedRecord, {"secret": "secret data", "source": {"secret": "source secret"}}),
            (PlainValidatedRecord, {"secret": "secret data"}),
            (TaggedSecretRecord, {"secret": "secret data"}),
            (OmittableRecord, {"secret": "secret data"}),
            (OmittableRecord, {}),
            (
                ReplacedSchemaRecord,
                {"secret": "secret data", "password": "secret data", "lookup_index": "sample"},
            ),
        ],
        ids=[
            "text",
            "optional",
            "date",
            "strict",
            "normalized",
            "blind-index",
            "nested",
            "mutual",
            "plain-validator",
            "tagged-union",
            "omittable",
            "omitted",
            "replaced-schema",
        ],
    )
    async def test_dumped_model_reloads(
        self, asynchronous: bool, record: type[BaseModel], data: dict[str, object]
    ):
        """Test that a model built from another's dump holds the same processed values and opens the same."""

        original = await build(record, asynchronous, **data)

        reloaded = await build(record, asynchronous, **original.model_dump())

        assert reloaded == original
        assert await decrypt(reloaded, asynchronous) == await decrypt(original, asynchronous)

    @ASYNC_PATHS
    @pytest.mark.parametrize("record", [FrozenRecord, FrozenFieldsRecord], ids=["model", "fields"])
    async def test_frozen_fields_processed(self, asynchronous: bool, record: type[BaseModel]):
        """Test that frozen fields are processed, reload and decrypt, and still refuse assignment."""

        original = await build(
            record, asynchronous, secret="secret data", password="secret data", lookup_index="sample"
        )

        reloaded = await build(record, asynchronous, **original.model_dump())

        assert isinstance(original.secret, EncryptedValue)
        assert isinstance(original.password, HashedValue)
        assert isinstance(original.lookup_index, BlindIndexValue)
        assert reloaded == original
        assert (await decrypt(reloaded, asynchronous)).secret == "secret data"

        for field_name in record.model_fields:
            with pytest.raises(ValidationError, match="frozen"):
                setattr(reloaded, field_name, "other data")

        assert reloaded.secret == "secret data"

    async def test_dumped_root_model_reloads(self):
        """Test that a root model built from another's dump opens to the original value."""

        reloaded = RootSecretRecord.model_validate(RootSecretRecord("secret data").model_dump())

        assert reloaded.decrypt_data().root == "secret data"

    async def test_strict_json_input_processed(self):
        """Test that a strict encrypted date still reads the text JSON holds a date as."""

        record = StrictJoinedRecord.model_validate_json('{"joined_on": "1990-05-04"}')

        assert isinstance(record.joined_on, EncryptedValue)
        assert record.decrypt_data().joined_on == date(1990, 5, 4)

    async def test_stored_text_reloads_once_named(self):
        """Test that ciphertext read back from JSON opens once it is named as an encrypted value."""

        stored = json.loads(EncryptedRecord(secret="secret data").model_dump_json())

        reloaded = EncryptedRecord(secret=EncryptedValue(stored["secret"]))

        assert reloaded.decrypt_data().secret == "secret data"

    async def test_base64_json_reloads_once_named(self, fake_sync_kms: FakeSyncKMSClient):
        """Test that AWS ciphertext and a blind index read back from base64 JSON reload once named."""

        original = Base64Record(secret="secret data", lookup_index="sample")
        stored = json.loads(original.model_dump_json())

        reloaded = Base64Record(
            secret=EncryptedValue(base64.urlsafe_b64decode(stored["secret"])),
            lookup_index=BlindIndexValue(base64.urlsafe_b64decode(stored["lookup_index"])),
        )

        assert reloaded == original
        assert reloaded.decrypt_data().secret == "secret data"

    @LATER_NAMED_HOLDERS
    async def test_later_named_type_reloads(self, holder: TypeAdapter[object], held: str):
        """Test that a holder built before its model's field resolved keeps the field's ciphertext."""

        original = holder.validate_json(held % '"secret data"')

        assert holder.validate_python(holder.dump_python(original)) == original

    @LATER_NAMED_HOLDERS
    async def test_later_named_type_hides_input(self, holder: TypeAdapter[object], held: str):
        """Test that a holder built before its model's field resolved hides the value the field refuses."""

        with pytest.raises(ValidationError) as refused:
            holder.validate_python(json.loads(held % "1234"))

        field_errors = [details for details in refused.value.errors() if "secret" in details["loc"]]

        assert field_errors
        assert "1234" not in repr(field_errors)

    async def test_plain_validator_hides_input(self):
        """Test that an encrypted field checked by a plain validator hides the value it refuses."""

        with pytest.raises(ValidationError) as refused:
            PlainValidatedRecord(secret="secret data past the limit")

        assert "secret data" not in repr(refused.value.errors())

    @pytest.mark.parametrize("from_json", [False, True], ids=["python", "json"])
    @pytest.mark.parametrize(
        ("holder", "held"),
        [
            (TypeAdapter(QuotedAliasRecord), '{"secret": "secret data"}'),
            (TypeAdapter(NewTypeRecord), '{"secret": "secret data"}'),
            (TypeAdapter(BoundedRecord), '{"secret": "secret data"}'),
            (QUOTED_ADAPTER, '[{"secret": "secret data"}]'),
        ],
        ids=["quoted-alias", "new-type", "bounded-type-variable", "recursive-quoted-alias"],
    )
    async def test_hidden_marker_refused(self, holder: TypeAdapter[object], held: str, from_json: bool):
        """Test that a field whose marker processing cannot see is refused instead of kept in the clear."""

        with pytest.raises(TypeError, match="'secret' of .* is marked Encrypted"):
            if from_json:
                holder.validate_json(held)
            else:
                holder.validate_python(json.loads(held))

    @pytest.mark.parametrize("hidden", [NewSecret, QuotedSecret], ids=["new-type", "quoted-alias"])
    @pytest.mark.parametrize(
        "annotation",
        [
            SkipValidation(),
            ValidateAs(str, str),
            PlainValidator(str),
            GetPydanticSchema(
                lambda source, handler: custom_error_schema(
                    handler(source), "refused", custom_error_message="Refused"
                )
            ),
        ],
        ids=["skip-validation", "validate-as", "plain-validator", "custom-error"],
    )
    async def test_hidden_marker_refused_under_replaced_schema(self, hidden: object, annotation: object):
        """Test that a hidden marker is refused when an annotation replaces or wraps the schema holding it."""

        class ReplacedRecord(BaseModel):
            """Model replacing the schema of its marked field."""

            secret: Annotated[hidden, annotation]

        with pytest.raises(TypeError, match="'secret' of ReplacedRecord is marked Encrypted"):
            ReplacedRecord(secret="secret data")

    async def test_declared_serializer_applied_once_decrypted(self):
        """Test that a serializer declared before the marker gets the decrypted value and never ciphertext."""

        record = SerializedRecord(secret="secret data")

        assert record.model_dump()["secret"] == record.secret
        assert record.decrypt_data().model_dump() == {"secret": "SECRET DATA"}

    async def test_hidden_marker_refused_by_async_init(self):
        """Test that async construction refuses a field whose marker processing cannot see."""

        with pytest.raises(TypeError, match="'secret' of .* is marked Encrypted"):
            await QuotedAliasRecord.async_init(secret="secret data")

    @pytest.mark.parametrize(
        ("container", "value"),
        [
            (list[Annotated[str, Encrypted]], ["secret data"]),
            (deque[Annotated[str, Encrypted]], ["secret data"]),
            (tuple[int, Annotated[str, Encrypted]], [1, "secret data"]),
            (dict[str, Annotated[str, Encrypted]], {"first": "secret data"}),
            (OrderedDict[str, Annotated[str, Encrypted]], {"first": "secret data"}),
            (Counter[Annotated[str, Encrypted]], {"secret data": 1}),
            (Annotated[str, Encrypted] | list[Annotated[str, Encrypted]], "secret data"),
        ],
        ids=["list", "deque", "tuple", "dict", "ordered-dict", "counter", "field-and-items"],
    )
    async def test_marked_container_items_refused(self, container: object, value: object):
        """Test that a marker on a container's items is refused instead of leaving them in the clear."""

        class ContainerRecord(BaseModel):
            """Model marking the items of the container under test."""

            secrets: container

        with pytest.raises(TypeError, match="'secrets' of ContainerRecord marks the items"):
            ContainerRecord(secrets=value)

    @ASYNC_PATHS
    async def test_text_resembling_ciphertext_encrypted(self, asynchronous: bool):
        """Test that plain text or bytes spelling a genuine ciphertext are encrypted like any other value."""

        sealed = bytes(AnyEncryptedRecord(data="secret data").data)

        for lookalike in (sealed, sealed.decode("ascii")):
            record = await build(AnyEncryptedRecord, asynchronous, data=lookalike)

            assert record.data != sealed
            assert (await decrypt(record, asynchronous)).data == lookalike

    @ASYNC_PATHS
    async def test_text_resembling_hash_hashed(self, asynchronous: bool):
        """Test that plain text spelling a genuine hash is hashed like any other value."""

        hashed = bytes(HashedRecord(password="secret data").password)

        record = await build(HashedRecord, asynchronous, password=hashed.decode("ascii"))

        assert isinstance(record.password, HashedValue)
        assert record.password != hashed

    async def test_value_processed_for_other_marker_encrypted(self):
        """Test that a hash given to an encrypted field is encrypted rather than kept."""

        hashed = HashedRecord(password="secret data").password

        record = EncryptedRecord(secret=hashed)

        assert isinstance(record.secret, EncryptedValue)
        assert record.decrypt_data().secret == hashed.decode("ascii")

    @pytest.mark.parametrize(
        ("record", "data"),
        [
            (NormalizedSecretRecord, {"secret": "secret data past the limit"}),
            (JoinedRecord, {"joined_on": "secret data"}),
            (ExtendedRecord, {"password": "secret data", "secret": "secret data"}),
        ],
        ids=["constraint", "type", "missing-sibling"],
    )
    @pytest.mark.parametrize("from_json", [False, True], ids=["python", "json"])
    async def test_error_message_hides_input(
        self, record: type[BaseModel], data: dict[str, str], from_json: bool
    ):
        """Test that a refused model's message leaves out the values it was given."""

        with pytest.raises(ValidationError) as refused:
            if from_json:
                record.model_validate_json(json.dumps(data))
            else:
                record.model_validate(data)

        assert "secret data" not in str(refused.value)

    @pytest.mark.parametrize(
        ("secret", "error_type", "message"),
        [
            ("secret data past the limit", "string_too_long", "String should have at most 20 characters"),
            ("secret data\n", "unprintable", "Text must be printable"),
        ],
        ids=["built-in", "custom"],
    )
    async def test_marked_field_hides_input_from_outer_schema(
        self, secret: str, error_type: str, message: str
    ):
        """Test that a schema holding the model gets each error's type, place and message, but not the value."""

        with pytest.raises(ValidationError) as refused:
            TypeAdapter(list[NormalizedSecretRecord]).validate_python([{"secret": secret}])

        (details,) = refused.value.errors()

        assert (details["type"], details["loc"], details["msg"]) == (error_type, (0, "secret"), message)
        assert "secret data" not in repr(details)
        assert "secret data" not in str(refused.value)

    async def test_inherited_fields_processed(self):
        """Test that a subclass encrypts and hashes the annotated fields it declares beside inherited ones."""

        record = ExtendedRecord(name="sample name", password="sample password", secret="secret data")

        assert record.name == "sample name"
        assert isinstance(record.password, HashedValue)
        assert isinstance(record.secret, EncryptedValue)

    @pytest.mark.parametrize(
        ("writer", "reader"),
        [
            (LeftSecretRecord, RightSecretRecord),
            (LeftSecretRecord, SharedSecretRecord),
            (GenericSecretRecord[int], GenericSecretRecord[str]),
            (GenericSecretRecord[int], GenericSecretRecord),
        ],
        ids=["sibling-subclass", "declaring-class", "other-parametrization", "generic-origin"],
    )
    async def test_inherited_field_shares_declaring_context(
        self, writer: type[SharedSecretRecord], reader: type[SharedSecretRecord]
    ):
        """Test that a field sealed through one class opens through another sharing its declaring class."""

        sealed = writer(secret="secret data").secret

        assert reader(secret=sealed).decrypt_data().secret == "secret data"

    async def test_dump_carries_processed_values(self):
        """Test that a dump carries the ciphertext and hash rather than the plaintext."""

        record = MixedRecord(
            name="sample name", secret="secret data", password="secret data", lookup_index="sample"
        )
        dumped = record.model_dump()

        assert dumped["secret"] == record.secret
        assert dumped["password"] == record.password
        assert b"secret data" not in (dumped["secret"], dumped["password"])

    @pytest.mark.parametrize(
        ("record", "data", "expected"),
        [
            (EncryptedRecord, {"secret": "secret data"}, {"secret": "secret data"}),
            (JoinedRecord, {"joined_on": date(1990, 5, 4)}, {"joined_on": "1990-05-04"}),
        ],
        ids=["text", "date"],
    )
    async def test_decrypted_dump_carries_plaintext(
        self, record: type[BaseModel], data: dict[str, str | date], expected: dict[str, str]
    ):
        """Test that a decrypted model dumps each field's plaintext as its declared type does."""

        decrypted = record(**data).decrypt_data()

        with warnings.catch_warnings():
            warnings.simplefilter("error")

            assert decrypted.model_dump(mode="json") == expected

    @pytest.mark.parametrize(
        ("record", "data", "mode"),
        [
            (
                ExtendedRecord,
                {"name": "sample name", "password": "secret data", "secret": "secret data"},
                "python",
            ),
            (
                ExtendedRecord,
                {"name": "sample name", "password": "secret data", "secret": "secret data"},
                "json",
            ),
            (OptionalRecord, {"secret": "secret data"}, "python"),
            (TextIndexedRecord, {"lookup_index": "sample"}, "python"),
        ],
        ids=["encrypted-and-hashed", "encrypted-and-hashed-json", "optional", "blind-index"],
    )
    async def test_dump_emits_no_warning(self, record: type[BaseModel], data: dict[str, str], mode: str):
        """Test that dumping a model holding processed values emits no serializer warning."""

        processed = record(**data)

        with warnings.catch_warnings():
            warnings.simplefilter("error")

            processed.model_dump(mode=mode)

    @pytest.mark.parametrize(
        ("record", "data", "expected"),
        [
            (EncryptedRecord, {"secret": "secret data"}, ["secret"]),
            (OptionalRecord, {"secret": None}, ["secret"]),
            (OptionalRecord, {}, []),
        ],
        ids=["value", "explicit-none", "default-none"],
    )
    async def test_annotated_field_lookup(
        self, record: type[BaseModel], data: dict[str, str | None], expected: list[str]
    ):
        """Test that the lookup lists fields given a value or an explicit None, and omits defaults."""

        fields = record(**data).get_annotated_fields(Encrypted)

        assert list(fields) == expected
        assert all(isinstance(field, AnnotatedFieldInfo) for field in fields.values())
        assert all(field.matched_metadata == (Encrypted,) for field in fields.values())

    async def test_construction_looks_up_each_annotation_once(self, monkeypatch: pytest.MonkeyPatch):
        """Test that sealing a new model looks up each kind of annotated field once."""

        requested: list[tuple[object, ...]] = []
        get_annotated_fields = BaseModel.get_annotated_fields

        def counting_lookup(model: BaseModel, *annotations: object) -> dict[str, AnnotatedFieldInfo]:
            """Record each lookup before delegating to the real one."""

            requested.append(annotations)

            return get_annotated_fields(model, *annotations)

        monkeypatch.setattr(BaseModel, "get_annotated_fields", counting_lookup)

        MixedRecord(name="sample name", secret="secret data", password="secret", lookup_index="sample")

        assert requested == [(Encrypted,), (Hashed,), (BlindIndex,)]

    async def test_unmarked_field_validates_without_lookup(self, monkeypatch: pytest.MonkeyPatch):
        """Test that validating an unmarked field behind a plain validator looks up no annotations."""

        lookup = Mock()
        monkeypatch.setattr("pydantic_encryption.models.base.collect_annotated_fields", lookup)

        UnmarkedValidatedRecord(name="sample name")

        lookup.assert_not_called()

    @pytest.mark.parametrize(
        ("record", "data", "phase", "expected_type"),
        [
            (EncryptedRecord, {"secret": "secret data"}, "async_encrypt_data", EncryptedValue),
            (HashedRecord, {"password": "secret data"}, "async_hash_data", HashedValue),
            (IndexedRecord, {"lookup_index": "sample"}, "async_blind_index_data", BlindIndexValue),
        ],
        ids=["encrypt", "hash", "blind-index"],
    )
    async def test_async_phase_processes_deferred_fields(
        self, record: type[BaseModel], data: dict[str, str], phase: str, expected_type: type[bytes]
    ):
        """Test that each async phase processes the fields deferred construction left untouched."""

        with deferred_crypto():
            model = record(**data)

        (field,) = data

        assert not isinstance(getattr(model, field), expected_type)

        await getattr(model, phase)()

        assert isinstance(getattr(model, field), expected_type)

    async def test_async_post_init_runs_every_phase(self):
        """Test that the async post-init encrypts, hashes and indexes a deferred model."""

        with deferred_crypto():
            record = MixedRecord(
                name="sample name", secret="secret data", password="secret", lookup_index="sample"
            )

        await record.async_post_init()

        assert isinstance(record.secret, EncryptedValue)
        assert isinstance(record.password, HashedValue)
        assert isinstance(record.lookup_index, BlindIndexValue)

    @pytest.mark.parametrize(
        "phase", ["async_encrypt_data", "async_decrypt_data", "async_hash_data", "async_blind_index_data"]
    )
    async def test_async_phase_without_fields_changes_nothing(self, phase: str):
        """Test that an async phase over a model with nothing to process leaves it as it was."""

        with deferred_crypto():
            record = PlainRecord(name="sample name")

        await getattr(record, phase)()

        assert record.name == "sample name"

    @ASYNC_PATHS
    async def test_unset_method_refused(self, monkeypatch: pytest.MonkeyPatch, asynchronous: bool):
        """Test that encrypting or decrypting raises when no encryption method is configured."""

        with deferred_crypto():
            record = EncryptedRecord(secret="secret data")

        monkeypatch.setattr(settings, "ENCRYPTION_METHOD", None)

        with pytest.raises(ValueError, match="ENCRYPTION_METHOD must be set"):
            if asynchronous:
                await record.async_encrypt_data()
            else:
                record.encrypt_data()

        with pytest.raises(ValueError, match="ENCRYPTION_METHOD must be set"):
            await decrypt(record, asynchronous)

    async def test_async_init_validates_input(self):
        """Test that async construction still validates its input."""

        with pytest.raises(ValidationError):
            await AgedRecord.async_init(age="not a number", secret="secret data")

    @ASYNC_PATHS
    @pytest.mark.parametrize("method", list(BlindIndexMethod))
    async def test_blind_index_is_deterministic_digest(
        self, asynchronous: bool, method: BlindIndexMethod, sample: SampleRecord, other_sample: SampleRecord
    ):
        """Test that a value indexes to the same 32-byte digest on both paths, and another value differs."""

        class MethodRecord(BaseModel):
            """Model indexing its field with the method under test."""

            lookup_index: Annotated[str | bytes, BlindIndex(method)]

        first = (await build(MethodRecord, asynchronous, lookup_index=sample.name)).lookup_index

        assert isinstance(first, BlindIndexValue)
        assert len(first) == 32
        assert first == MethodRecord(lookup_index=sample.name).lookup_index
        assert first != MethodRecord(lookup_index=other_sample.name).lookup_index

    async def test_blind_index_reads_bytes_as_text(self, sample: SampleRecord):
        """Test that UTF-8 bytes index the same as the text they encode."""

        assert (
            IndexedRecord(lookup_index=sample.name.encode("utf-8")).lookup_index
            == IndexedRecord(lookup_index=sample.name).lookup_index
        )

    async def test_blind_index_methods_differ(self, sample: SampleRecord):
        """Test that the two methods index one value differently."""

        assert (
            IndexedRecord(lookup_index=sample.name).lookup_index
            != Argon2Record(lookup_index=sample.name).lookup_index
        )

    async def test_blind_index_kept_as_given(self, sample: SampleRecord):
        """Test that a field already holding a blind index is not indexed again."""

        index = IndexedRecord(lookup_index=sample.name).lookup_index

        assert IndexedRecord(lookup_index=index).lookup_index == index

    async def test_text_only_field_indexed(self, sample: SampleRecord):
        """Test that a field declared as text alone is indexed through the async path."""

        record = await TextIndexedRecord.async_init(lookup_index=sample.name)

        assert record.lookup_index == IndexedRecord(lookup_index=sample.name).lookup_index

    @ASYNC_PATHS
    async def test_missing_index_key_refused(self, monkeypatch: pytest.MonkeyPatch, asynchronous: bool):
        """Test that indexing raises without BLIND_INDEX_SECRET_KEY, unless the field is empty."""

        monkeypatch.setattr(settings, "BLIND_INDEX_SECRET_KEY", None)

        assert (await build(OptionalIndexedRecord, asynchronous)).lookup_index is None

        with deferred_crypto():
            record = IndexedRecord(lookup_index="sample")

        with pytest.raises(ValueError, match="BLIND_INDEX_SECRET_KEY must be set"):
            if asynchronous:
                await record.async_blind_index_data()
            else:
                record.blind_index_data()

    async def test_bare_blind_index_class_refused(self):
        """Test that annotating with the BlindIndex class instead of an instance raises."""

        with pytest.raises(TypeError, match="must be annotated with a BlindIndex"):
            BareIndexRecord(lookup_index="sample")

    @pytest.mark.parametrize(
        ("flags", "message"),
        [
            (
                {"strip_non_characters": True, "strip_non_digits": True},
                "strip_non_characters and strip_non_digits cannot both be True",
            ),
            (
                {"normalize_to_lowercase": True, "normalize_to_uppercase": True},
                "normalize_to_lowercase and normalize_to_uppercase cannot both be True",
            ),
        ],
        ids=["strip", "case"],
    )
    async def test_conflicting_index_flags_refused(self, flags: dict[str, bool], message: str):
        """Test that two normalization flags that contradict each other are refused."""

        with pytest.raises(ValueError, match=message):
            BlindIndex(BlindIndexMethod.HMAC_SHA256, **flags)

    @pytest.mark.parametrize(
        ("flags", "raw", "normalized"),
        [
            ({"normalize_to_lowercase": True}, "Hello@Example.COM", "hello@example.com"),
            ({"strip_whitespace": True}, "  first   second  ", "first second"),
            ({"strip_trailing_punctuation": True}, "first second.", "first second"),
            ({"strip_non_digits": True}, "a1 (b2) c3-d4", "1234"),
        ],
        ids=["lowercase", "strip-whitespace", "strip-trailing-punctuation", "strip-non-digits"],
    )
    async def test_raw_value_indexed_as_normalized(self, flags: dict[str, bool], raw: str, normalized: str):
        """Test that a raw value indexes the same as its normalized form."""

        class NormalizedRecord(BaseModel):
            """Model indexing its field with the flags under test."""

            lookup_index: Annotated[str | bytes, BlindIndex(BlindIndexMethod.HMAC_SHA256, **flags)]

        assert (
            NormalizedRecord(lookup_index=raw).lookup_index
            == NormalizedRecord(lookup_index=normalized).lookup_index
        )

    @pytest.mark.parametrize(
        "marker", [Hashed, BlindIndex(BlindIndexMethod.HMAC_SHA256)], ids=["hashed", "blind-index"]
    )
    async def test_non_text_digest_field_refused(self, marker: object):
        """Test that hashing or indexing a field holding neither str nor bytes names the field it refused."""

        class PinRecord(BaseModel):
            """Model marking a field that is not text."""

            pin: Annotated[int, marker]

        with pytest.raises(TypeError, match="'pin'"):
            PinRecord(pin=1234)

    async def test_non_text_ciphertext_refused(self):
        """Test that decrypting a field reassigned to a non-ciphertext value names the field it refused."""

        record = JoinedRecord(joined_on=date(1990, 5, 4))
        record.joined_on = date(1990, 5, 5)

        with pytest.raises(TypeError, match="'joined_on'"):
            record.decrypt_data()

    @pytest.mark.parametrize("value", [["secret"], {"secret": 1}], ids=["list", "dict"])
    async def test_unsupported_type_refused(self, value: object):
        """Test that a value of a type no encrypted value holds is refused instead of stored as its repr."""

        with pytest.raises(TypeError, match=repr(type(value).__name__)):
            AnyEncryptedRecord(data=value)

    async def test_encryption_needs_no_sqlalchemy(self):
        """Test that encrypting a model field needs nothing from the SQLAlchemy integration."""

        environment = {
            "ENCRYPTION_METHOD": "fernet",
            "ENCRYPTION_KEY": settings.ENCRYPTION_KEY or "",
            "PATH": "/usr/bin:/bin",
        }

        result = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-c", NO_SQLALCHEMY_SCRIPT],
            capture_output=True,
            text=True,
            env=environment,
            check=False,
        )

        assert result.returncode == 0, result.stderr

    async def test_declared_method_and_key_used(self, monkeypatch: pytest.MonkeyPatch, fernet_key: str):
        """Test that a model declaring its method by name and its key seals under them, not the settings."""

        class DeclaredRecord(BaseModel, encryption_method="fernet", encryption_key=fernet_key):
            """Model declaring its own method and key."""

            secret: Annotated[str, Encrypted]

        monkeypatch.setattr(settings, "ENCRYPTION_METHOD", None)
        record = DeclaredRecord(secret="secret data")
        plaintext = FernetAdapter.decrypt(
            record.secret, key=fernet_key, associated_data=record.field_context("secret")
        )

        assert decode_value(plaintext) == "secret data"
        assert record.decrypt_data().secret == "secret data"

    async def test_declared_index_key_used(self, sample: SampleRecord):
        """Test that a model declaring a blind index key indexes under it, not BLIND_INDEX_SECRET_KEY."""

        assert DeclaredIndexRecord(
            lookup_index=sample.name
        ).lookup_index == HMACSHA256Adapter.compute_blind_index(sample.name, b"sample-model-index-key")

    async def test_undeclared_model_reads_settings(self):
        """Test that a model declaring no settings seals under the configured method and key."""

        record = EncryptedRecord(secret="secret data")
        plaintext = FernetAdapter.decrypt(record.secret, associated_data=record.field_context("secret"))

        assert decode_value(plaintext) == "secret data"

    async def test_field_context_names_model_and_field(self, sample: SampleRecord):
        """Test that a field's context spells out its module, class and field name."""

        assert sample.field_context("secret") == derive_field_context(
            SampleRecord.__module__, "SampleRecord", "secret"
        )

    async def test_undeclared_field_context_refused(self, sample: SampleRecord):
        """Test that asking for the context of a field no class declares names the field it refused."""

        with pytest.raises(TypeError, match="'missing'"):
            sample.field_context("missing")

    async def test_ciphertext_bound_to_its_field(self, sample: SampleRecord):
        """Test that one field's ciphertext fails to open under a sibling field's context."""

        assert sample.field_context("secret") != sample.field_context("name")

        with pytest.raises(InvalidToken):
            FernetAdapter.decrypt(sample.secret, associated_data=sample.field_context("name"))
