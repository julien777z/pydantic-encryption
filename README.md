# Pydantic Encryption

Field-level encryption, hashing, and blind indexing for Pydantic models, with SQLAlchemy column types for the same.

## Features

- Encrypted, hashed, and blind-indexed fields on Pydantic models
- SQLAlchemy column types for encrypted values, hashes, blind indexes, and PostgreSQL arrays
- Every ciphertext bound to the column, row, or field it belongs to, and refused anywhere else
- Values return as the Python type they were stored as, not as bytes
- Fernet and AWS KMS backends, or your own
- Sync and async paths, with decryption batched across a session and deferred to first read
- Blind indexes for equality search over encrypted data, with normalization and per-row salts

## Installation

```bash
pip install pydantic-encryption
```

Optional extras:

```bash
pip install "pydantic-encryption[sqlalchemy]"  # SQLAlchemy integration
pip install "pydantic-encryption[aws]"         # AWS KMS encryption
pip install "pydantic-encryption[all]"         # All optional dependencies
```

## Quick Start

Annotate a field with `Encrypted` or `Hashed` and it is processed during model initialization:

```python
from datetime import date
from typing import Annotated
from pydantic_encryption import BaseModel, Encrypted, Hashed


class User(BaseModel):
    name: str
    address: Annotated[str, Encrypted]
    joined_on: Annotated[date, Encrypted]
    password: Annotated[str, Hashed]


user = User(name="John Doe", address="123 Main St", joined_on=date(2026, 1, 2), password="secret123")

print(user.name)           # "John Doe"
print(repr(user.address))  # <EncryptedValue: 120 bytes>
print(user.password)       # argon2 hash bytes

user.decrypt_data()
print(user.address)    # "123 Main St"
print(user.joined_on)  # datetime.date(2026, 1, 2)
```

`decrypt_data()` decrypts every `Encrypted` field in place and returns `self`, so it can be chained. A field comes back as the type it declares, so `joined_on` decrypts to a `date` rather than to the string it was serialized as.

## Configuration

Set the encryption method via environment variable. There is no default — it must be set explicitly to use `Encrypted` fields. Each setting comes from the environment, else from `.env.local`, else from `.env` in the working directory.

```bash
ENCRYPTION_METHOD=aws      # AWS KMS (requires AWS_KMS_KEY_ARN, AWS_KMS_REGION, etc.)
ENCRYPTION_METHOD=fernet   # Fernet symmetric encryption (requires ENCRYPTION_KEY)
```

### Fernet

```bash
# Generate a key
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# Set environment variables
ENCRYPTION_METHOD=fernet
ENCRYPTION_KEY=your_generated_key
```

`ENCRYPTION_KEY` is the root key, and must be a Fernet key such as the command above prints: any other value is refused when a value is sealed or opened. Each context's key is derived from it with HKDF-SHA256, so one key covers every column and a token still only opens under the context it was sealed for.

### AWS KMS

```bash
ENCRYPTION_METHOD=aws
AWS_KMS_KEY_ARN=arn:aws:kms:us-east-1:123456789:key/your-key-id
AWS_KMS_REGION=us-east-1
AWS_KMS_ACCESS_KEY_ID=your_access_key
AWS_KMS_SECRET_ACCESS_KEY=your_secret_key
```

As an alternative to `AWS_KMS_KEY_ARN`, separate encrypt/decrypt keys are supported for key rotation or read-only scenarios:

```bash
AWS_KMS_ENCRYPT_KEY_ARN=arn:aws:kms:...encrypt-key
AWS_KMS_DECRYPT_KEY_ARN=arn:aws:kms:...decrypt-key
```

Use one mode or the other — combining `AWS_KMS_KEY_ARN` with either split variant raises a validation error. A decrypt-only key alone is allowed (read-only workloads).

One KMS data key seals many values, and an unwrapped data key opens many, so KMS is called once per key rather than once per value. The bounds on that reuse, and on the calls themselves, are settings. Each process holds its own keys and its own limits:

| Setting | Default | Bounds |
|---------|---------|--------|
| `AWS_KMS_DATA_KEY_MAX_USES` | `1000` | Values one data key seals before a fresh one is generated, at most `2**32` |
| `AWS_KMS_DATA_KEY_MAX_AGE_SECONDS` | `300` | How long one data key seals values; the adapter stops holding it when this expires |
| `AWS_KMS_UNWRAPPED_KEY_CACHE_SIZE` | `512` | Unwrapped data keys held in memory, least recently used evicted first |
| `AWS_KMS_UNWRAPPED_KEY_MAX_AGE_SECONDS` | `300` | How long an unwrapped data key is reused; the adapter stops holding it when this expires |
| `AWS_KMS_MAX_IN_FLIGHT_UNWRAPS` | `512` | KMS unwraps one process runs at once; async callers are also bounded by the event loop's default executor |
| `AWS_KMS_CONNECT_TIMEOUT_SECONDS` | `2` | How long one KMS connection attempt waits |
| `AWS_KMS_READ_TIMEOUT_SECONDS` | `5` | How long one KMS call waits for its reply |
| `AWS_KMS_MAX_ATTEMPTS` | `2` | KMS attempts per call, the first included, under the SDK's standard retry mode |

Every value still carries its own nonce and its own context, so sharing a data key changes how often KMS is called and nothing about what a ciphertext opens under.

A held key keeps sealing or opening values for up to its maximum age after KMS access is revoked, and a value opened with a held key makes no KMS call, so it leaves no KMS audit record of its own.

### Per Model

Override encryption settings on a model instead of relying on environment variables:

```python
import os
from typing import Annotated
from pydantic_encryption import BaseModel, Encrypted, EncryptionMethod


class SpecialUser(
    BaseModel,
    encryption_method=EncryptionMethod.FERNET,
    encryption_key=os.environ["SPECIAL_USER_ENCRYPTION_KEY"],
):
    email: Annotated[bytes, Encrypted]
```

Supported kwargs: `encryption_method`, `encryption_key`, `blind_index_key`. Falls back to env vars if not set, and a blank value is refused. A Fernet `encryption_key` is a Fernet key, like `ENCRYPTION_KEY`. AWS KMS seals under the configured key ARN, so a model that uses it cannot declare or inherit an `encryption_key`.

## Supported Types

Encrypted columns and `Encrypted` model fields alike preserve the Python type of your data:

`str`, `bytes`, `bool`, `int`, `float`, `Decimal`, `UUID`, `date`, `datetime`, `time`, `timedelta`

An enum member that is also one of these types is stored as its value. A `time` whose zone gives no fixed offset raises `ValueError`. A value of any other type raises `TypeError`, as does a `Hashed` or `BlindIndex` field holding neither `str` nor `bytes`.

A marker belongs on a field of a `pydantic_encryption` model. Anywhere else, it does not process the value:

| Where the marker is | What happens |
|---------------------|--------------|
| On a container's items, as in `list[Annotated[str, Encrypted]]` | Constructing the model raises `TypeError` naming the field. Hold a list of models that each have an encrypted field instead. |
| Inside a `NewType`, an alias written as a string, or a type variable's bound | Constructing the model raises `TypeError` naming the field |
| In any place above, on a field whose schema is discarded: by a plain validator or `SkipValidation` with a custom serializer, as annotations or as `@field_validator(mode="plain")` and `@field_serializer`, or by `GetPydanticSchema` or another hook that builds an unrelated schema | The value is kept as given, with no error |
| Inside a dataclass, a `NamedTuple`, a `TypedDict` or a plain Pydantic model | The value is kept as given, with no error |

## Async Models

Use `async_init()` to construct models with async encryption, hashing, and blind indexing, and `async_decrypt_data()` for async decryption:

```python
user = await User.async_init(
    name="John", address="123 Main St", joined_on=date(2026, 1, 2), password="secret"
)
await user.async_decrypt_data()
```

All phases (encrypt, hash, blind-index) run concurrently in an `asyncio.TaskGroup`, on the model and on every encrypted model constructed inside it, however deeply nested. A model you built beforehand and pass in stays as you gave it.

## Saving and Reloading

A model built from another's `model_dump()` keeps its ciphertexts, hashes and blind indexes as they are:

```python
saved = user.model_dump()
restored = User.model_validate(saved)
restored.decrypt_data()
```

What marks a value as processed is its type: `EncryptedValue`, `HashedValue` or `BlindIndexValue`. A field keeps a value of its own marker's type without running its validators or constraints again, and processes every other value, including text that reads like a ciphertext or a hash. A custom serializer that returns a processed value as another type, such as a hash as `str`, drops that mark, so name the value as below before reloading it.

JSON and other text formats carry no types, so name each processed value as you read it back from a store you trust:

```python
import json
from pydantic_encryption import EncryptedValue, HashedValue

stored = json.loads(user.model_dump_json())
restored = User.model_validate(
    {
        **stored,
        "address": EncryptedValue(stored["address"]),
        "joined_on": EncryptedValue(stored["joined_on"]),
        "password": HashedValue(stored["password"]),
    }
)
```

AWS KMS ciphertexts and blind indexes are not UTF-8 text. To write them as JSON, set `ser_json_bytes="base64"` in the model's `model_config`, and pass each value through `base64.urlsafe_b64decode` before naming it.

## Secrets in Errors

Validating data into a model prints no input values when it fails. An `Encrypted`, `Hashed` or `BlindIndex` field of a `pydantic_encryption` model also hides its value from `ValidationError.errors()` when it refuses Python data, including when a plain Pydantic model holds that model.

These outputs still carry input. `model_validate_strings()` counts as JSON input here:

| Output | How to hide it |
|--------|--------|
| `errors()` and `json()` of JSON input, of an error about the whole record, such as a missing field, or of a value under an unknown field name that `extra="forbid"` refuses | `errors(include_input=False)`, `json(include_input=False)` |
| A plain Pydantic model or `TypeAdapter` printing an error about JSON input, or about a whole record or an unknown field name in a model it holds | `hide_input_in_errors=True` in its own config |
| The message of an error your own validator raises with its input in it | Keep the input out of the message |
| The error for assigning to a frozen field or model, when printed | Print `errors(include_input=False)` |
| A discriminated union's error for an unknown tag, whose message names the submitted tag | Keep secrets out of the discriminator field |
| SQLAlchemy's `StatementError`, which prints a statement's parameters when a value cannot be sealed | `create_engine(..., hide_parameters=True)` |

## SQLAlchemy Integration

Install with `pip install "pydantic-encryption[sqlalchemy]"`.

```python
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session

from pydantic_encryption import (
    SQLAlchemyEncryptedValue,
    SQLAlchemyHashedValue,
    SQLAlchemyBlindIndexValue,
    BlindIndexMethod,
)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str]
    email: Mapped[bytes] = mapped_column(SQLAlchemyEncryptedValue())
    password: Mapped[bytes] = mapped_column(SQLAlchemyHashedValue())
    blind_index_email: Mapped[bytes] = mapped_column(
        SQLAlchemyBlindIndexValue(BlindIndexMethod.HMAC_SHA256)
    )


engine = create_engine("sqlite:///:memory:")
Base.metadata.create_all(engine)

with Session(engine) as session:
    user = User(
        username="john",
        email="john@example.com",
        password="secret123",
        blind_index_email="john@example.com",
    )
    session.add(user)
    session.commit()

    # Query by blind index — automatically hashed
    found = session.query(User).filter(
        User.blind_index_email == "john@example.com"
    ).first()
    print(found.email)  # decrypted
```

### Arrays (PostgreSQL)

```python
from pydantic_encryption import SQLAlchemyPGEncryptedArray

tags: Mapped[list[str] | None] = mapped_column(SQLAlchemyPGEncryptedArray(), nullable=True)
```

Each element is individually encrypted. Requires PostgreSQL.

### Literal SQL

A statement compiled with `literal_binds` renders encrypted, hashed and blind-index values as the dialect's binary literal on PostgreSQL, SQLite, MySQL, MariaDB, SQL Server and Oracle. Any other dialect raises `CompileError` instead of rendering the value.

### Async Decryption

`TypeDecorator` is sync by contract, so slow backends (AWS KMS) can block the event loop. Two paths:

- **Default.** Under `AsyncSession`, decryption uses SQLAlchemy's greenlet bridge so each call yields the event loop. Argon2 hashing and blind-indexing use the same bridge.
- **On-access batch decrypt.** `DeferredDecryptMixin` defers each encrypted column until the first read, then batch-decrypts that column across every sibling instance loaded into the same session, decrypting and decoding each cell concurrently. Each cell opens or fails on its own, so one that fails never stops the others. Columns the caller never reads stay encrypted and cost nothing.

Mix the helper into any model with encrypted columns and read as usual:

```python
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker
from pydantic_encryption import DeferredDecryptMixin, SQLAlchemyEncryptedValue


class User(Base, DeferredDecryptMixin):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[bytes] = mapped_column(SQLAlchemyEncryptedValue())


Session = async_sessionmaker(engine, expire_on_commit=False)

async with Session() as session:
    result = await session.execute(select(User))
    users = result.scalars().all()

    # First read of `email` batch-decrypts it across every user in the session.
    for user in users:
        print(user.email)
```

`decrypt_pending_fields(session)` is an optional escape hatch when you need to pre-warm every encrypted column on every loaded row before leaving the session context (e.g. serializing outside a greenlet spawn):

```python
from pydantic_encryption import decrypt_pending_fields

async with Session() as session:
    users = (await session.execute(select(User))).scalars().all()

    # Decrypt every encrypted column on every row loaded so far.
    await decrypt_pending_fields(session)

    payload = [{"id": u.id, "email": u.email} for u in users]
```

`finalize_sqlalchemy_session(session)` commits, returning the pooled connection, then decrypts the pending rows. The session needs `expire_on_commit=False`, since a commit otherwise clears the rows it would decrypt. Handy on read endpoints that would otherwise hold a DB connection through descriptor-driven KMS decryption:

```python
from pydantic_encryption import finalize_sqlalchemy_session

async with Session() as session:
    users = (await session.execute(select(User))).scalars().all()
    await finalize_sqlalchemy_session(session)  # commit releases the connection, then decrypt
    return [{"id": u.id, "email": u.email} for u in users]
```

**Manual helpers** for rows loaded outside a session or flat ciphertext lists:

```python
from pydantic_encryption import decrypt_rows, decrypt_values


async with AsyncSession(engine) as session:
    users = (await session.execute(select(User))).scalars().all()
    ciphertexts = (await session.execute(select(User.__table__.c.email))).scalars().all()

    await users[0].decrypt()                              # one mixin instance
    await User.decrypt_many(users)                        # batch of one class
    await decrypt_rows(users, User.email)                 # InstrumentedAttribute or column names
    await decrypt_values(ciphertexts, context=User.email)     # flat ciphertexts; preserves None positions
```

`decrypt_rows`, `decrypt_many` and `.decrypt()` write back every cell that opens, then raise one `ExceptionGroup` holding every cell that failed to decrypt or decode. `decrypt_rows` raises `ValueError` for a column name none of the rows map. `decrypt_values` returns nothing when any value fails: it raises the same group instead.

### Catching Accidental Ciphertext Access

Reads go through the on-access descriptor. When the underlying cell is still an `EncryptedValue`, the descriptor prefers an async batch decrypt over the session's pending siblings (via SQLAlchemy's greenlet bridge), and transparently falls back to a synchronous decrypt either when the read happens outside a greenlet or when the instance is detached from any session. Each cell in the batch opens or fails on its own: a sibling whose cell fails stays sealed and raises only when it is read itself.

An `EncryptedValue` only reaches user code if something bypasses the descriptor entirely (raw `state.dict[col]`, a logged row). Coercing it via `str(value)` / `f"{value}"` / `"%s" % value` raises `EncryptedValueAccessError`. `repr(value)` is a safe `<EncryptedValue: N bytes>` marker, and `bytes(value)` returns the raw ciphertext. Use `is_encrypted(value)` to guard at a boundary.

## Context Binding

Every ciphertext is bound to the context it belongs to. That context is authenticated on encrypt and required on decrypt, so a value lifted out of one column fails to open anywhere else.

Contexts are derived, so there is nothing to pass in the common case:

| Value | Context |
|-------|---------|
| A column | `table.column`, or `schema.table.column` where the table names a schema |
| An array element | the context of the array column itself |
| A model field | `\field.module.Model.field`, naming the class that declares the field |
| A context passed explicitly | `\declared.` followed by the name passed, escaped |

A column inherited from a mixin binds separately for each table that inherits it, and one type binds one column — a type already attached to a column refuses a second. Escaping doubles every backslash in a name and puts one before every separator, so a backslash that starts an escaped name is followed by another backslash or a separator, never a letter. A model field's context starts with `\field.` and an explicitly passed context with `\declared.`, so a model field, an explicit context, a column and a row never share one, and no two columns share one, however they are named.

Row binding needs a table that names a schema, so a row whose column derives its context binds to `schema.table.column` followed by its primary key: four or more segments, where a derived column context has two or three. Such a row never shares a context with a derived column, a model field or another such row.

`derive_column_context`, `derive_row_context`, `derive_field_context` and `derive_declared_context` apply these rules, so a migration can name what a value binds to without reimplementing them. Each returns the full context, which an adapter's `decrypt(ciphertext, associated_data=context)` takes:

```python
from pydantic_encryption import derive_column_context, derive_field_context, derive_row_context

derive_column_context("users", "email")                    # b"users.email"
derive_column_context("users", "email", schema="archive")  # b"archive.users.email"
derive_field_context("app", "User", "email")               # b"\\field.app.User.email"
derive_row_context("users", "email", "42", schema="app")   # b"app.users.email.42"
derive_declared_context("draft-payloads")                  # b"\\declared.draft-payloads"
```

The context is authenticated but never written into the ciphertext, so it is part of the stored contract: renaming a table or column re-binds what it writes from then on, and values stored under the old name no longer open, unless the column declares where its values were sealed (below). A model field binds to the module and qualified name of the class that declares it, so its subclasses and generic parametrizations share one context, and those names are part of the contract in the same way: renaming or moving the declaring class, or redeclaring the field in a subclass, re-binds it.

A renamed table or column keeps reading what it stored by declaring the location it was sealed at, with `sealed_at`. Its values, rows included, then keep binding to that location's derived context, for what it reads and what it writes, with no re-encryption:

```python
from pydantic_encryption import ColumnLocation

secret: Mapped[bytes] = mapped_column(
    SQLAlchemyEncryptedValue(row_bound=True, sealed_at=ColumnLocation(table="users", column="secret", schema_name="app"))
)
```

A column takes either a context name or `sealed_at`, never both.

Pass a context explicitly only where nothing can be derived, such as a value that never reaches a column:

```python
draft = SQLAlchemyEncryptedValue("draft-payloads").encrypt_cell(payload)  # binds to b"\\declared.draft-payloads"
```

`await decrypt_values([draft], context="draft-payloads")` opens it under the same name. `decrypt_values` takes a column's attribute or a declared name, never a full context.

### Binding a Cell to Its Row

A column context stops a ciphertext moving between columns. `row_bound=True` also stops one moving between rows of the same column:

```python
secret: Mapped[bytes] = mapped_column(SQLAlchemyEncryptedValue(row_bound=True))
```

Each cell then binds to `schema.table.column.<primary key>`, which `derive_row_context` names. A row-bound column requires five things, and says so rather than binding something weaker:

- **A table that names a schema**, directly or through its `MetaData`. Without one, a row's context could read the same as a column's or another row's in a table that names one.
- **`DeferredDecryptMixin` on the mapped class.** A column type sees only the value it is handed, never the row, so row-bound cells seal as the row is inserted or updated and open through the deferred read path, which has the instance.
- **A primary key that exists before the insert** — one the application assigns, or one with a zero-argument client-side default such as `default=uuid.uuid4`, a `functools.partial` or a callable instance. A server-generated key, or a default that reads the insert's context, does not exist until the insert it would have to be written into.
- **A primary key of an integer, UUID, `String` or `Text` type**, checked as the mapping is configured. The row key is the key's canonical form: an integer's digits, a UUID's lower-case hyphenated form however it was assigned, or the text as given. A key of any other type, such as `Numeric`, `DateTime` or fixed-width `CHAR`, can read back in another form than the one written, so the mapping refuses it.
- **A UUID primary key the database stores natively**, as PostgreSQL does. Where a UUID key is stored as text — on a database with no native UUID type, such as SQLite, MySQL or Oracle, or with `native_uuid=False` — text in more than one spelling reads back as the same UUID, so row binding refuses to seal or load such a row. Give those tables an integer, `String` or `Text` key instead.

Changing a row's primary key through the ORM keeps its row-bound cells reading: until the flush, they open under the key the row was stored with, and the flush re-seals them under the key it moves to, loaded or not. A Core or ORM bulk `update()` statement that changes the key fires no mapper events, so it re-seals nothing, and the row's cells no longer open.

A Core statement, such as a migration backfill, holds a `Table` and a row's values rather than a mapped instance. `table_row_key` gives that row the key the ORM binds it to, from its primary key values by column key and the dialect the statement runs on, and refuses what the ORM refuses: the same key types, a UUID key stored as text, and a missing key value:

```python
from pydantic_encryption.integrations.sqlalchemy import table_row_key

secret_type = table.c.secret.type
context = secret_type.cell_context(*table_row_key(table, {"id": row.id}, connection.dialect))
sealed = secret_type.encrypt_cell("secret data", context=context)
```

It names the row by the table's own primary key, in the table's column order. A mapped class whose mapper declares another primary key than its table's binds its rows by the mapper's key, so a cell sealed under the table's key does not open through that class.

A row-bound cell written as ciphertext rather than plaintext must already open under the row it is written to. A row copied to a new key with `make_transient` still holds cells sealed for the row it came from, and nothing records that row once its identity is cleared, so the flush cannot re-seal them: it raises `ValueError` naming the column instead of storing a cell nothing could read. Read the cells before copying the row, or assign their plaintext, and the flush seals them under the new key. A row inserted again after a rollback keeps the cells its first flush sealed for it.

Encrypted arrays decrypt on the read path, where no row is in scope, so they bind their column and take no `row_bound` argument.

### Backends

Both backends bind. AWS KMS authenticates the context in the AES-GCM tag. A Fernet token has no field for it, so Fernet binds by key separation instead: each context gets its own key derived from `ENCRYPTION_KEY`, and a token carried into another context fails its authentication check there.

## Blind Indexes

Blind indexes enable equality searches on encrypted data by storing a deterministic keyed hash alongside the ciphertext. Set `BLIND_INDEX_SECRET_KEY` via environment variable.

```python
from typing import Annotated
from pydantic_encryption import BaseModel, BlindIndex, BlindIndexMethod


class User(BaseModel):
    email_index: Annotated[str | bytes, BlindIndex(BlindIndexMethod.HMAC_SHA256)]
```

### Methods

| Method | Description |
|--------|-------------|
| `BlindIndexMethod.HMAC_SHA256` | Fast HMAC-SHA256 keyed hash. Standard choice. |
| `BlindIndexMethod.ARGON2` | Memory-hard Argon2 hash with deterministic salt. Better brute-force resistance. |

### Normalization

Normalize values before hashing to ensure consistent lookups:

```python
email_index: Annotated[str | bytes, BlindIndex(
    BlindIndexMethod.HMAC_SHA256,
    normalize_to_lowercase=True,
    strip_whitespace=True,
)]
```

Available options:

| Option | Effect |
|--------|--------|
| `strip_whitespace` | Strip leading/trailing whitespace, collapse internal whitespace |
| `strip_non_characters` | Remove all non-letter characters (keep only a-zA-Z) |
| `strip_non_digits` | Remove all non-digit characters (keep only 0-9) |
| `strip_trailing_punctuation` | Remove trailing periods and commas from each whitespace-separated token, dropping any token left empty |
| `normalize_to_lowercase` | Convert to lowercase |
| `normalize_to_uppercase` | Convert to uppercase |

Flags apply to `bytes` as to the UTF-8 text they hold; bytes on a field or column with no flags are hashed as given.

Normalization determines the hashed value, so changing a field's flags changes the indexes computed for the values those flags touch. Recompute stored indexes when flags change.

### Computing Indexes Directly

`make_blind_index` computes a `BlindIndexValue` outside the annotation/column path — handy for query filters or bulk-write precomputation:

```python
from pydantic_encryption import make_blind_index, BlindIndexMethod

index = make_blind_index("john@example.com", method=BlindIndexMethod.HMAC_SHA256, normalize_to_lowercase=True)
```

It takes the same normalization options, resolves the key from `BLIND_INDEX_SECRET_KEY` (override with `key=...`), and passes an existing `BlindIndexValue` through unchanged.

### Per-Row Salt

Pass a `salt` to fold a per-row identifier (e.g. an organization or user id) into the hash, so the same value indexes differently per row and can't be correlated by a reader without the key:

```python
a = make_blind_index("john@example.com", method=BlindIndexMethod.HMAC_SHA256, salt=org_a_id.bytes)
b = make_blind_index("john@example.com", method=BlindIndexMethod.HMAC_SHA256, salt=org_b_id.bytes)  # a != b
```

Lookups must use the same salt the row was written with; `salt=None` (default) is identical to an unsalted index. On a SQLAlchemy column, assigning a plain string stores an **unsalted** index, so salt both the write and the query with a precomputed value from `make_blind_index_value` (which uses the column's own flags):

```python
bidx = User.__table__.c.blind_index_email.type

user.blind_index_email = bidx.make_blind_index_value("john@example.com", salt=tenant_id.bytes)
session.query(User).filter(
    User.blind_index_email == bidx.make_blind_index_value("john@example.com", salt=tenant_id.bytes)
)
```

## Custom Encryption or Hashing

Subclass `BaseModel` and override any of `encrypt_data`, `hash_data`, `blind_index_data` (or their async variants) to plug in your own logic. The post-init hook runs automatically:

```python
from pydantic_encryption import BaseModel


class MyModel(BaseModel):
    def encrypt_data(self) -> None:
        # your encryption logic (mutate self in-place)
        ...
```

To implement a new backend instead of replacing the per-model path, subclass `EncryptionAdapter` or `BlindIndexAdapter` and register it for a method with `register_encryption_backend` / `register_blind_index_backend` from `pydantic_encryption.adapters.registry`. An encryption adapter receives a model's own `encryption_key` as `key`, or `None`. Async variants are inherited by default — override `async_encrypt` / `async_decrypt` only for natively-async backends.

## Local Development

```bash
pip install -e ".[dev,all]"   # install with the development and optional dependencies
pytest -v                     # run the tests
black . && isort .            # format and sort imports
pyright                       # check types
```

The integration tier runs against a Docker-managed PostgreSQL, so Docker must be available to run the full suite.
