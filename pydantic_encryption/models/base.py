import asyncio
import contextvars
import sys
from collections.abc import Coroutine, Mapping
from functools import partial
from typing import ClassVar, Final, LiteralString, Never, Self, cast

from pydantic import BaseModel as PydanticBaseModel
from pydantic import ConfigDict, GetCoreSchemaHandler, ValidationError, ValidatorFunctionWrapHandler
from pydantic_core import ErrorDetails, InitErrorDetails, PydanticCustomError
from pydantic_core.core_schema import CoreSchema, json_or_python_schema, no_info_wrap_validator_function
from pydantic_super_model import (
    AnnotatedFieldInfo,
    SuperModelMixin,
    SuperModelPydanticMixin,
    collect_annotated_fields,
)

from pydantic_encryption.adapters.base import BlindIndexAdapter, EncryptionAdapter
from pydantic_encryption.adapters.blind_index.factory import resolve_blind_index_key
from pydantic_encryption.adapters.hashing.argon2 import Argon2Adapter
from pydantic_encryption.adapters.registry import configured_encryption_backend, get_blind_index_backend
from pydantic_encryption.context import derive_field_context
from pydantic_encryption.normalization import normalize_value
from pydantic_encryption.serialization import async_decode_value, decode_value, encode_value
from pydantic_encryption.types import (
    PROCESSED_TYPES_KEY,
    BlindIndex,
    BlindIndexValue,
    Encrypted,
    EncryptedValue,
    EncryptionMethod,
    FieldMarker,
    Hashed,
    TaggedBytes,
)

if sys.version_info >= (3, 14):
    import annotationlib

__all__ = ["BaseModel", "SecureModel"]

FIELD_MARKERS: Final[tuple[type[FieldMarker], ...]] = (Encrypted, Hashed, BlindIndex)
HIDDEN_INPUT: Final[str] = "<hidden>"

deferred_models: contextvars.ContextVar[list["SecureModel"] | None] = contextvars.ContextVar(
    "deferred_models", default=None
)


def own_annotations(owner: type) -> Mapping[str, object]:
    """Return the annotations a class declares itself, leaving out those it inherits."""

    if sys.version_info >= (3, 14):
        return annotationlib.get_annotations(owner, format=annotationlib.Format.FORWARDREF)

    return owner.__dict__.get("__annotations__", {})


def unparametrized(owner: type) -> type:
    """Return the generic class a parametrized model was made from, or the class itself."""

    metadata: Mapping[str, object] = getattr(owner, "__pydantic_generic_metadata__", None) or {}
    origin = metadata.get("origin")

    return origin if isinstance(origin, type) else owner


def hide_error_input(details: ErrorDetails) -> InitErrorDetails:
    """Return one validation error with its input hidden."""

    hidden = InitErrorDetails(
        type=details["type"], loc=details["loc"], input=HIDDEN_INPUT, ctx=details.get("ctx", {})
    )

    if "url" not in details:
        hidden["type"] = PydanticCustomError(
            cast(LiteralString, details["type"]), cast(LiteralString, details["msg"]), details.get("ctx")
        )

    return hidden


def keep_processed_value(
    processed_types: tuple[type[TaggedBytes], ...], value: object, handler: ValidatorFunctionWrapHandler
) -> object:
    """Keep a value already processed for its field, and validate any other without showing it in errors."""

    if isinstance(value, processed_types):
        return value

    try:
        return handler(value)
    except ValidationError as error:
        line_errors = [hide_error_input(details) for details in error.errors()]

        raise ValidationError.from_exception_data(error.title, line_errors, hide_input=True) from None


def keep_marked_value(
    model: type[SuperModelMixin], field_name: str, value: object, handler: ValidatorFunctionWrapHandler
) -> object:
    """Keep a value already processed for the field's markers, read from the model once it is built."""

    processed_types = tuple(
        marker.processed_type
        for marker in FIELD_MARKERS
        if field_name in collect_annotated_fields(model, marker)
    )

    if not processed_types:
        return handler(value)

    return keep_processed_value(processed_types, value, handler)


def marked_processed_types(
    schema: CoreSchema, handler: GetCoreSchemaHandler
) -> tuple[type[TaggedBytes], ...]:
    """Return the types the markers on a field's schema, or on what it wraps, give its processed values."""

    inner_schemas: list[CoreSchema] = []

    if schema["type"] == "definition-ref":
        inner_schemas.append(handler.resolve_ref_schema(schema))
    elif (
        schema["type"] == "default"
        or schema["type"] == "nullable"
        or schema["type"] == "function-before"
        or schema["type"] == "function-wrap"
        or schema["type"] == "function-after"
    ):
        inner_schemas.append(schema["schema"])
    elif schema["type"] == "union":
        inner_schemas.extend(
            choice[0] if isinstance(choice, tuple) else choice for choice in schema["choices"]
        )
    elif schema["type"] == "chain":
        inner_schemas.extend(schema["steps"])
    elif schema["type"] == "json-or-python":
        inner_schemas.append(schema["python_schema"])
    elif schema["type"] == "lax-or-strict":
        inner_schemas.append(schema["lax_schema"])

    return (
        *(schema.get("metadata") or {}).get(PROCESSED_TYPES_KEY, ()),
        *(
            processed_type
            for inner_schema in inner_schemas
            for processed_type in marked_processed_types(inner_schema, handler)
        ),
    )


def keep_processed_first(
    schema: CoreSchema, handler: GetCoreSchemaHandler, model: type[SuperModelMixin], field_name: str
) -> CoreSchema:
    """Return a field's schema, keeping a processed value ahead of everything the field declares."""

    if schema["type"] == "default":
        schema["schema"] = keep_processed_first(schema["schema"], handler, model, field_name)

        return schema

    try:
        processed_types = marked_processed_types(schema, handler)
    except LookupError:
        keep_value = partial(keep_marked_value, model, field_name)
    else:
        if not processed_types:
            return schema

        keep_value = partial(keep_processed_value, processed_types)

    return json_or_python_schema(
        json_schema=schema,
        python_schema=no_info_wrap_validator_function(keep_value, schema),
    )


def keep_processed_fields(
    schema: CoreSchema, handler: GetCoreSchemaHandler, model: type[SuperModelMixin]
) -> None:
    """Keep processed values in every marked field of a model's schema."""

    if schema["type"] == "model-fields":
        for field_name, field_schema in schema["fields"].items():
            field_schema["schema"] = keep_processed_first(field_schema["schema"], handler, model, field_name)
    elif schema["type"] == "model" and schema.get("root_model"):
        schema["schema"] = keep_processed_first(schema["schema"], handler, model, "root")
    elif (
        schema["type"] == "model"
        or schema["type"] == "function-before"
        or schema["type"] == "function-wrap"
        or schema["type"] == "function-after"
    ):
        keep_processed_fields(schema["schema"], handler, model)


class SecureModel(SuperModelMixin):
    """Base class for encryptable and hashable models."""

    _encryption_method: ClassVar[EncryptionMethod | None] = None
    _encryption_key: ClassVar[str | None] = None
    _blind_index_key: ClassVar[str | None] = None

    def __init_subclass__(
        cls,
        *,
        encryption_method: EncryptionMethod | str | None = None,
        encryption_key: str | None = None,
        blind_index_key: str | None = None,
        **kwargs: object,
    ) -> None:
        """Record the encryption settings a model declares."""

        super().__init_subclass__(**kwargs)

        if encryption_method is not None:
            if isinstance(encryption_method, str):
                encryption_method = EncryptionMethod(encryption_method)
            cls._encryption_method = encryption_method

        if encryption_key is not None:
            cls._encryption_key = encryption_key

        if blind_index_key is not None:
            cls._blind_index_key = blind_index_key

    @staticmethod
    def nonempty_field_values(fields: dict[str, AnnotatedFieldInfo]) -> dict[str, object]:
        """Extract raw values from annotated field info, dropping ``None`` entries."""

        return {
            field_name: annotated_field.value
            for field_name, annotated_field in fields.items()
            if annotated_field.value is not None
        }

    @staticmethod
    def text_field_values(fields: dict[str, object]) -> dict[str, str | bytes]:
        """Narrow field values to the text a hash or ciphertext takes, refusing any other type."""

        text_values: dict[str, str | bytes] = {}

        for field_name, value in fields.items():
            if not isinstance(value, str | bytes):
                raise TypeError(
                    f"Field {field_name!r} holds type {type(value).__name__!r}, not str or bytes."
                )

            text_values[field_name] = value

        return text_values

    def collect_encryption_fields(
        self,
    ) -> tuple[type[EncryptionAdapter], str | None, dict[str, object]] | None:
        """Resolve encryption backend/key and collect field values."""

        fields = self.nonempty_field_values(self.get_annotated_fields(Encrypted))

        if not fields:
            return None

        return configured_encryption_backend(self._encryption_method), self._encryption_key, fields

    def collect_hash_fields(self) -> dict[str, str | bytes]:
        """Collect non-``None`` values for fields annotated with ``Hashed``."""

        return self.text_field_values(self.nonempty_field_values(self.get_annotated_fields(Hashed)))

    def collect_blind_index_tasks(self) -> list[tuple[str, type[BlindIndexAdapter], str | bytes, bytes]]:
        """Return ``(field_name, backend, normalized_value, key_bytes)`` tuples."""

        fields = self.get_annotated_fields(BlindIndex)
        tasks: list[tuple[str, type[BlindIndexAdapter], str | bytes, bytes]] = []
        key_bytes: bytes | None = None

        for field_name, value in self.text_field_values(self.nonempty_field_values(fields)).items():
            if isinstance(value, BlindIndexValue):
                continue

            annotation = fields[field_name].matched_metadata[0]

            if not isinstance(annotation, BlindIndex):
                raise TypeError(f"Field {field_name!r} must be annotated with a BlindIndex(...) instance.")

            normalized = normalize_value(value, annotation.normalization_flags)

            if key_bytes is None:
                key_bytes = resolve_blind_index_key(self._blind_index_key)

            backend = get_blind_index_backend(annotation.method)

            tasks.append((field_name, backend, normalized, key_bytes))

        return tasks

    def store_field_value(self, field_name: str, value: object) -> None:
        """Store the value processing a field gave it."""

        setattr(self, field_name, value)

    async def async_apply(self, items: list[tuple[str, Coroutine[object, Never, object]]]) -> None:
        """Await each coroutine under a TaskGroup and store its result in the field it is named for."""

        async with asyncio.TaskGroup() as tg:
            tasks = [(name, tg.create_task(coro)) for name, coro in items]

        for name, task in tasks:
            self.store_field_value(name, task.result())

    @classmethod
    def declaring_class(cls, field_name: str) -> type:
        """Return the class that declares a field, which its subclasses and parametrizations share."""

        for owner in cls.__mro__:
            if field_name in own_annotations(owner):
                return unparametrized(owner)

        raise TypeError(f"No class of {cls.__name__} declares a field named {field_name!r}.")

    def field_context(self, field_name: str) -> bytes:
        """Bind a field's ciphertext to the class that declares the field and the field's name."""

        owner = self.declaring_class(field_name)

        return derive_field_context(owner.__module__, owner.__qualname__, field_name)

    def encrypt_data(self) -> None:
        """Encrypt fields annotated with ``Encrypted`` in-place."""

        collected = self.collect_encryption_fields()

        if collected is None:
            return

        backend, key, fields = collected

        for field_name, value in fields.items():
            if isinstance(value, EncryptedValue):
                continue

            self.store_field_value(
                field_name,
                backend.encrypt(encode_value(value), key=key, associated_data=self.field_context(field_name)),
            )

    def hash_data(self) -> None:
        """Hash fields annotated with ``Hashed`` in-place."""

        for field_name, value in self.collect_hash_fields().items():
            self.store_field_value(field_name, Argon2Adapter.hash(value))

    def blind_index_data(self) -> None:
        """Compute blind indexes for fields annotated with ``BlindIndex`` in-place."""

        for field_name, backend, value, key_bytes in self.collect_blind_index_tasks():
            self.store_field_value(field_name, backend.compute_blind_index(value, key_bytes))

    def decrypt_data(self) -> Self:
        """Decrypt all ``Encrypted`` fields in-place and return ``self`` for chaining."""

        collected = self.collect_encryption_fields()

        if collected is None:
            return self

        backend, key, fields = collected

        for field_name, value in self.text_field_values(fields).items():
            plaintext = backend.decrypt(value, key=key, associated_data=self.field_context(field_name))
            self.store_field_value(field_name, decode_value(plaintext))

        return self

    async def async_encrypt_data(self) -> None:
        """Asynchronously encrypt fields annotated with ``Encrypted``."""

        collected = self.collect_encryption_fields()

        if collected is None:
            return

        backend, key, fields = collected
        await self.async_apply(
            [
                (
                    name,
                    backend.async_encrypt(
                        encode_value(val), key=key, associated_data=self.field_context(name)
                    ),
                )
                for name, val in fields.items()
                if not isinstance(val, EncryptedValue)
            ]
        )

    async def async_hash_data(self) -> None:
        """Asynchronously hash fields annotated with ``Hashed``."""

        await self.async_apply(
            [(name, Argon2Adapter.async_hash(val)) for name, val in self.collect_hash_fields().items()]
        )

    async def async_blind_index_data(self) -> None:
        """Asynchronously compute blind indexes for fields annotated with ``BlindIndex``."""

        await self.async_apply(
            [
                (name, backend.async_compute_blind_index(value, key_bytes))
                for name, backend, value, key_bytes in self.collect_blind_index_tasks()
            ]
        )

    async def async_decrypt_data(self) -> Self:
        """Asynchronously decrypt all ``Encrypted`` fields and return ``self`` for chaining."""

        collected = self.collect_encryption_fields()

        if collected is None:
            return self

        backend, key, fields = collected
        await self.async_apply(
            [
                (
                    name,
                    async_decode_value(
                        backend.async_decrypt(val, key=key, associated_data=self.field_context(name))
                    ),
                )
                for name, val in self.text_field_values(fields).items()
            ]
        )

        return self

    def defer_crypto(self) -> bool:
        """Leave this model to the async construction in progress, returning whether there is one."""

        models = deferred_models.get()

        if models is None:
            return False

        models.append(self)

        return True

    def default_post_init(self) -> None:
        """Post-initialization hook that runs sync encrypt + hash + blind-index."""

        if self.defer_crypto():
            return

        self.encrypt_data()
        self.hash_data()
        self.blind_index_data()

    async def async_post_init(self) -> None:
        """Run async encrypt + hash + blind-index on this model's own fields."""

        async with asyncio.TaskGroup() as tg:
            tg.create_task(self.async_encrypt_data())
            tg.create_task(self.async_hash_data())
            tg.create_task(self.async_blind_index_data())


class BaseModel(SuperModelPydanticMixin, SecureModel):
    """Pydantic base model with automatic encryption, hashing, and blind indexing."""

    model_config = ConfigDict(hide_input_in_errors=True)

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: type[PydanticBaseModel], handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        """Return the model's schema, keeping processed values ahead of everything a marked field declares."""

        schema = handler(source)

        if not cls.__pydantic_complete__:
            keep_processed_fields(schema, handler, cls)

        return schema

    def store_field_value(self, field_name: str, value: object) -> None:
        """Store the value processing a field gave it, in a frozen field too."""

        if not (self.model_config.get("frozen") or type(self).model_fields[field_name].frozen):
            super().store_field_value(field_name, value)

            return

        object.__setattr__(self, field_name, value)
        self.model_fields_set.add(field_name)

    def model_post_init(self, context: object, /) -> None:
        """Encrypt, hash, and blind-index fields once validation completes."""

        self.default_post_init()
        super().model_post_init(context)

    def __copy__(self) -> Self:
        """Copy the model, leaving a copy made during async construction to it."""

        duplicate = super().__copy__()
        duplicate.defer_crypto()

        return duplicate

    def __deepcopy__(self, memo: dict[int, object] | None = None) -> Self:
        """Deep-copy the model, leaving a copy made during async construction to it."""

        duplicate = super().__deepcopy__(memo)
        duplicate.defer_crypto()

        return duplicate

    @classmethod
    async def async_init(cls, /, **data: object) -> Self:
        """Construct a model with async encryption, hashing, and blind indexing."""

        models: list[SecureModel] = []
        token = deferred_models.set(models)

        try:
            instance = cls(**data)
        finally:
            deferred_models.reset(token)

        async with asyncio.TaskGroup() as tg:
            for model in models:
                tg.create_task(model.async_post_init())

        return instance
