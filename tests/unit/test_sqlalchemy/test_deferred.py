import uuid
from collections.abc import Callable
from unittest.mock import patch

import pytest
from cryptography.fernet import InvalidToken
from sqlalchemy import CHAR, DateTime, Numeric, String, Uuid, insert, literal
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select
from sqlalchemy.engine import Dialect
from sqlalchemy.exc import StatementError
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    defer,
    load_only,
    make_transient,
    make_transient_to_detached,
    mapped_column,
)
from sqlalchemy.orm.interfaces import ORMOption
from sqlalchemy.types import TypeEngine

from pydantic_encryption.adapters.encryption.fernet import FernetAdapter
from pydantic_encryption.context import derive_row_context
from pydantic_encryption.integrations.sqlalchemy import DeferredDecryptMixin
from pydantic_encryption.integrations.sqlalchemy.deferred import install_descriptors
from pydantic_encryption.integrations.sqlalchemy.descriptor import DecryptOnAccessDescriptor
from pydantic_encryption.integrations.sqlalchemy.encryption import SQLAlchemyEncryptedValue
from pydantic_encryption.integrations.sqlalchemy.state import (
    PENDING_DECRYPT_KEY,
    read_raw_cell,
)
from pydantic_encryption.serialization import decode_value
from pydantic_encryption.types import EncryptedValue
from tests.unit.test_sqlalchemy.tables import (
    ContextKeyedRow,
    ExpressionKeyedRow,
    InstanceKeyedRow,
    Organization,
    PartialKeyedRow,
    PayloadRow,
    PlainSecretRow,
    RecordBase,
    RenamedColumnRow,
    RenamedRowBoundRecord,
    RowBoundRecord,
    SecretRow,
    ServerKeyedRow,
    UndeferredRow,
    UuidKeyedRow,
    make_row_key,
)
from tests.unit.test_sqlalchemy.utils import column_type_of, encrypt_for_row, encrypt_unknown_format


class TestDeferredDecryptMixin:
    """Test the deferred read path and row binding the mixin installs on a mapped class."""

    @pytest.fixture
    def stored_pair(self, sqlite_session: Session) -> dict[str, RowBoundRecord]:
        """Store two row-bound rows labelled first and second, and load them back sealed by label."""

        sqlite_session.add_all(
            [RowBoundRecord(secret=f"{label} secret", label=label) for label in ("first", "second")]
        )
        sqlite_session.flush()
        sqlite_session.expunge_all()

        return {row.label or "": row for row in sqlite_session.execute(select(RowBoundRecord)).scalars()}

    @pytest.mark.parametrize(
        ("row_class", "deferred"), [(SecretRow, True), (PlainSecretRow, False)], ids=["mixin", "plain"]
    )
    def test_mixin_defers_decryption(
        self, sqlite_dialect: Dialect, row_class: type[SecretRow], deferred: bool
    ):
        """Test that a mixed-in class reads ciphertext back sealed while a plain class decrypts on read."""

        column_type = column_type_of(row_class.__table__.c.secret, SQLAlchemyEncryptedValue)
        ciphertext = column_type.process_bind_param("secret data", sqlite_dialect)
        result = column_type.process_result_value(ciphertext, sqlite_dialect)

        assert column_type.deferred is deferred
        assert isinstance(result, EncryptedValue) is deferred
        assert (result == "secret data") is not deferred
        assert column_type.process_result_value(None, sqlite_dialect) is None

    def test_only_encrypted_columns_wrapped(self):
        """Test that encrypted attributes, renamed or not, are wrapped while plain ones keep theirs."""

        assert isinstance(Organization.__dict__["secret"], DecryptOnAccessDescriptor)
        assert isinstance(RenamedColumnRow.__dict__["secret"], DecryptOnAccessDescriptor)
        assert not isinstance(Organization.__dict__["name"], DecryptOnAccessDescriptor)
        assert not isinstance(Organization.__dict__["id"], DecryptOnAccessDescriptor)

    def test_second_install_keeps_descriptor(self):
        """Test that installing again does not wrap an already wrapped attribute."""

        installed = Organization.__dict__["secret"]

        install_descriptors(sa_inspect(Organization), Organization)

        assert Organization.__dict__["secret"] is installed

    def test_load_collects_into_session_bucket(self, sqlite_session: Session):
        """Test that queried instances join their session's bucket once each, grouped by class."""

        sqlite_session.add_all([SecretRow(id=1), SecretRow(id=2), PayloadRow(id=1)])
        sqlite_session.commit()
        sqlite_session.expunge_all()

        rows = sqlite_session.query(SecretRow).all()
        payload = sqlite_session.get(PayloadRow, 1)
        sqlite_session.refresh(rows[0])
        sqlite_session.refresh(rows[0])
        bucket = sqlite_session.info[PENDING_DECRYPT_KEY]

        assert set(bucket[SecretRow]) == set(rows)
        assert len(bucket[SecretRow]) == 2
        assert set(bucket[PayloadRow]) == {payload}

    @pytest.mark.parametrize(
        ("row_class", "key"),
        [(SecretRow, 1), (UuidKeyedRow, uuid.UUID(int=1))],
        ids=["column-bound", "text-stored-uuid-key"],
    )
    def test_load_without_query_ignored(
        self, sqlite_session: Session, row_class: type[RecordBase], key: object
    ):
        """Test that an instance loaded outside a query, as a merge without load is, starts no bucket."""

        detached = row_class(id=key)
        make_transient_to_detached(detached)

        sqlite_session.merge(detached, load=False)

        assert PENDING_DECRYPT_KEY not in sqlite_session.info

    def test_row_bound_cell_opens_from_own_row(self, sqlite_session: Session):
        """Test that a row-bound cell is sealed under the context naming its row and reads back there."""

        record = RowBoundRecord(secret="secret data")
        sqlite_session.add(record)
        sqlite_session.commit()
        sqlite_session.refresh(record)

        cell = read_raw_cell(record, "secret")
        context = derive_row_context("row_bound_records", "secret", record.id, schema="main")
        column_type = column_type_of(RowBoundRecord.__table__.c.secret, SQLAlchemyEncryptedValue)
        sqlite_session.expunge_all()

        assert isinstance(cell, EncryptedValue)
        assert decode_value(column_type.decrypt_cell(cell, context=context)) == "secret data"
        assert sqlite_session.execute(select(RowBoundRecord)).scalar_one().secret == "secret data"

    def test_renamed_table_cell_opens_at_sealed_location(self, sqlite_session: Session):
        """Test that a renamed table's row-bound cell is sealed and read under the location it declares."""

        record = RenamedRowBoundRecord(secret="secret data")
        sqlite_session.add(record)
        sqlite_session.commit()
        sqlite_session.refresh(record)

        cell = read_raw_cell(record, "secret")
        context = derive_row_context("row_bound_records", "secret", record.id, schema="main")
        column_type = column_type_of(RowBoundRecord.__table__.c.secret, SQLAlchemyEncryptedValue)
        sqlite_session.expunge_all()

        assert decode_value(column_type.decrypt_cell(cell, context=context)) == "secret data"
        assert sqlite_session.execute(select(RenamedRowBoundRecord)).scalar_one().secret == "secret data"

    def test_ciphertext_moved_to_another_row_refused(self, sqlite_session: Session):
        """Test that a cell carrying another row's ciphertext raises instead of decrypting."""

        first = RowBoundRecord(secret="first secret")
        second = RowBoundRecord(secret="second secret")
        sqlite_session.add_all([first, second])
        sqlite_session.commit()
        first_id, second_id = first.id, second.id
        sqlite_session.expunge_all()

        rows = {row.id: row for row in sqlite_session.execute(select(RowBoundRecord)).scalars()}
        stolen = read_raw_cell(rows[second_id], "secret")

        assert isinstance(stolen, EncryptedValue)

        sa_inspect(rows[first_id]).dict["secret"] = stolen

        with pytest.raises(InvalidToken):
            rows[first_id].secret

    def test_update_reseals_under_same_row(self, sqlite_session: Session):
        """Test that updating a row-bound cell keeps it readable from its own row."""

        record = RowBoundRecord(secret="first secret")
        sqlite_session.add(record)
        sqlite_session.commit()

        record.secret = "second secret"
        sqlite_session.commit()
        sqlite_session.expunge_all()

        assert sqlite_session.execute(select(RowBoundRecord)).scalar_one().secret == "second secret"

    @pytest.mark.parametrize("row_class", [RowBoundRecord, SecretRow], ids=["row-bound", "column-bound"])
    def test_empty_cell_stays_empty(self, sqlite_session: Session, row_class: type[SecretRow]):
        """Test that a cell holding nothing is stored and read back as nothing."""

        sqlite_session.add(row_class())
        sqlite_session.commit()
        sqlite_session.expunge_all()

        assert sqlite_session.execute(select(row_class)).scalar_one().secret is None

    def test_column_bound_row_round_trips(self, sqlite_session: Session):
        """Test that a mixed-in class with no row-bound column writes and reads as it otherwise would."""

        sqlite_session.add(SecretRow(secret="secret data"))
        sqlite_session.commit()
        sqlite_session.expunge_all()

        assert sqlite_session.execute(select(SecretRow)).scalar_one().secret == "secret data"

    @pytest.mark.parametrize(
        ("loader", "read_first", "expire_after_move", "selects"),
        [
            (None, False, False, 0),
            (None, True, False, 0),
            (load_only(RowBoundRecord.label), False, False, 1),
            (defer(RowBoundRecord.secret), False, False, 1),
            (None, False, True, 1),
        ],
        ids=["sealed", "read", "load-only", "defer", "expired-after-move"],
    )
    def test_cell_follows_new_primary_key(
        self,
        sqlite_session: Session,
        executed_statements: list[str],
        loader: ORMOption | None,
        read_first: bool,
        expire_after_move: bool,
        selects: int,
    ):
        """Test that a primary key change re-seals the row's cells, reading the unloaded ones in one SELECT."""

        sqlite_session.add(RowBoundRecord(secret="secret data"))
        sqlite_session.flush()
        sqlite_session.expunge_all()

        query = select(RowBoundRecord) if loader is None else select(RowBoundRecord).options(loader)
        moved = sqlite_session.execute(query).scalar_one()

        if read_first:
            assert moved.secret == "secret data"

        moved.id = make_row_key()

        if expire_after_move:
            sqlite_session.expire(moved, ["secret"])

        executed_statements.clear()
        sqlite_session.flush()
        flush_selects = [statement for statement in executed_statements if statement.startswith("SELECT")]
        moved_id = moved.id
        sqlite_session.expunge_all()

        reloaded = sqlite_session.get(RowBoundRecord, moved_id)

        assert len(flush_selects) == selects
        assert reloaded is not None
        assert (reloaded.secret, reloaded.note) == ("secret data", None)

    @pytest.mark.parametrize("read_label", ["first", "second"], ids=["moved-row", "other-row"])
    def test_cell_reads_between_key_change_and_flush(
        self, stored_pair: dict[str, RowBoundRecord], read_label: str
    ):
        """Test that a moved row's cell, and another row's, read before the flush re-seals the moved one."""

        stored_pair["first"].id = make_row_key()

        assert stored_pair[read_label].secret == f"{read_label} secret"

    @pytest.mark.parametrize(
        ("unreadable", "error"),
        [
            (lambda pair: read_raw_cell(pair["second"], "secret"), InvalidToken),
            (
                lambda pair: encrypt_unknown_format(
                    column_type_of(RowBoundRecord.__table__.c.secret, SQLAlchemyEncryptedValue).context_for(
                        pair["first"]
                    )
                ),
                RuntimeError,
            ),
        ],
        ids=["other-row-ciphertext", "unknown-format"],
    )
    def test_unreadable_cell_fails_only_its_own_row(
        self,
        stored_pair: dict[str, RowBoundRecord],
        unreadable: Callable[[dict[str, RowBoundRecord]], object],
        error: type[Exception],
    ):
        """Test that a cell failing to decrypt or decode leaves another row's read intact and raises on its own."""

        sa_inspect(stored_pair["first"]).dict["secret"] = unreadable(stored_pair)

        assert stored_pair["second"].secret == "second secret"

        with pytest.raises(error):
            stored_pair["first"].secret

    def test_copied_row_ciphertext_refused(
        self, sqlite_session: Session, stored_pair: dict[str, RowBoundRecord]
    ):
        """Test that inserting a row copied under a new key, its cell still sealed for the original, raises."""

        copied = stored_pair["first"]

        sqlite_session.expunge(copied)
        make_transient(copied)
        copied.id = make_row_key()

        sqlite_session.add(copied)

        with pytest.raises(ValueError, match="ciphertext in secret that does not open under the row"):
            sqlite_session.flush()

    @pytest.mark.parametrize("moved", [False, True], ids=["kept-key", "moved-key"])
    def test_assigned_ciphertext_refused(
        self, sqlite_session: Session, stored_pair: dict[str, RowBoundRecord], moved: bool
    ):
        """Test that updating a cell to another row's ciphertext raises, whether or not the row's key moves."""

        stored_pair["first"].secret = read_raw_cell(stored_pair["second"], "secret")

        if moved:
            stored_pair["first"].id = make_row_key()

        with pytest.raises(ValueError, match="ciphertext in secret that does not open under the row"):
            sqlite_session.flush()

    @pytest.mark.parametrize("moved", [False, True], ids=["kept-key", "moved-key"])
    def test_backend_failure_on_assigned_ciphertext_raised(
        self, sqlite_session: Session, stored_pair: dict[str, RowBoundRecord], moved: bool
    ):
        """Test that a backend failure opening an assigned ciphertext is raised as the backend raised it."""

        stored_pair["first"].secret = read_raw_cell(stored_pair["second"], "secret")

        if moved:
            stored_pair["first"].id = make_row_key()

        with (
            patch.object(FernetAdapter, "decrypt", side_effect=ConnectionError("backend unreachable")),
            pytest.raises(ConnectionError, match="backend unreachable"),
        ):
            sqlite_session.flush()

    @pytest.mark.parametrize(
        ("change", "expected", "decrypts"),
        [
            (lambda row: None, "secret data", 0),
            (lambda row: setattr(row, "secret", "updated secret"), "updated secret", 0),
            (lambda row: setattr(row, "label", "updated label"), "secret data", 0),
            (
                lambda row: setattr(
                    row, "secret", encrypt_for_row(row, RowBoundRecord.__table__.c.secret, "updated secret")
                ),
                "updated secret",
                1,
            ),
        ],
        ids=["plaintext-insert", "plaintext-update", "other-column-update", "own-row-ciphertext-update"],
    )
    def test_written_cell_decrypts(
        self,
        sqlite_session: Session,
        change: Callable[[RowBoundRecord], object],
        expected: str,
        decrypts: int,
    ):
        """Test that a flush decrypts only ciphertext assigned to a row-bound cell and stores it when it opens."""

        record = RowBoundRecord(secret="secret data")

        with patch.object(FernetAdapter, "decrypt", side_effect=FernetAdapter.decrypt) as counted:
            sqlite_session.add(record)
            sqlite_session.flush()
            change(record)
            sqlite_session.flush()

        record_id = record.id
        sqlite_session.expunge_all()

        reloaded = sqlite_session.get(RowBoundRecord, record_id)

        assert counted.call_count == decrypts
        assert reloaded is not None
        assert reloaded.secret == expected

    def test_cell_sealed_for_its_row_inserted_again(self, sqlite_session: Session):
        """Test that a row inserted again after a rollback keeps the cell its first flush sealed for it."""

        record = RowBoundRecord(secret="secret data")

        sqlite_session.add(record)
        sqlite_session.flush()
        sqlite_session.rollback()

        assert isinstance(read_raw_cell(record, "secret"), EncryptedValue)

        sqlite_session.add(record)
        sqlite_session.commit()
        record_id = record.id
        sqlite_session.expunge_all()

        reloaded = sqlite_session.get(RowBoundRecord, record_id)

        assert reloaded is not None
        assert reloaded.secret == "secret data"

    def test_expunged_row_left_out_of_batch(
        self, sqlite_session: Session, stored_pair: dict[str, RowBoundRecord]
    ):
        """Test that reading a row leaves a row expunged from its session out of the batch it decrypts."""

        sqlite_session.expunge(stored_pair["first"])

        assert stored_pair["second"].secret == "second secret"
        assert isinstance(read_raw_cell(stored_pair["first"], "secret"), EncryptedValue)

    @pytest.mark.parametrize(
        "row_class",
        [RowBoundRecord, PartialKeyedRow, InstanceKeyedRow],
        ids=["function", "partial", "instance"],
    )
    def test_zero_argument_key_default_applied(self, sqlite_session: Session, row_class: type[RecordBase]):
        """Test that a primary key's zero-argument default names the row its cells bind to."""

        sqlite_session.add(row_class(secret="secret data"))
        sqlite_session.commit()
        sqlite_session.expunge_all()

        assert sqlite_session.execute(select(row_class)).scalar_one().secret == "secret data"

    @pytest.mark.parametrize("read_first", [False, True], ids=["sealed", "read"])
    def test_cell_untouched_when_key_kept(self, sqlite_session: Session, read_first: bool):
        """Test that updating another column leaves a cell's ciphertext as it was, read or not."""

        record = RowBoundRecord(secret="secret data", label="before")
        sqlite_session.add(record)
        sqlite_session.flush()
        record_id = record.id
        sqlite_session.expunge_all()

        stored = sqlite_session.get(RowBoundRecord, record_id)
        assert stored is not None
        sealed = read_raw_cell(stored, "secret")

        if read_first:
            assert stored.secret == "secret data"

        stored.label = "after"
        sqlite_session.flush()
        sqlite_session.expunge_all()

        reloaded = sqlite_session.get(RowBoundRecord, record_id)

        assert reloaded is not None
        assert reloaded.label == "after"
        assert read_raw_cell(reloaded, "secret") == sealed

    @pytest.mark.parametrize(
        ("row_class", "error", "message"),
        [
            (ExpressionKeyedRow, ValueError, "has no id yet"),
            (ContextKeyedRow, ValueError, "has no id yet"),
            (ServerKeyedRow, ValueError, "has no id yet"),
            (UndeferredRow, StatementError, "binds each row separately"),
        ],
        ids=["expression-key", "context-key", "server-key", "undeferred"],
    )
    def test_unnameable_row_refused(
        self, sqlite_session: Session, row_class: type[RowBoundRecord], error: type[Exception], message: str
    ):
        """Test that a row-bound cell raises where no row key exists before the insert that stores it."""

        sqlite_session.add(row_class(secret="secret data"))

        with pytest.raises(error, match=message):
            sqlite_session.flush()

    def test_text_stored_uuid_key_refused_on_write(self, sqlite_session: Session):
        """Test that a flush refuses to seal a cell whose UUID key the database stores as text."""

        sqlite_session.add(UuidKeyedRow(secret="secret data"))

        with pytest.raises(
            ValueError, match=r"main\.uuid_keyed_rows\.id is a UUID primary key stored as text"
        ):
            sqlite_session.flush()

    def test_text_stored_uuid_key_refused_on_load(self, sqlite_session: Session):
        """Test that a stored row spelling another row's UUID key, with its ciphertext, is refused on load."""

        table = UuidKeyedRow.__table__
        sealed_row = UuidKeyedRow(id=uuid.uuid4())
        copied_cell = encrypt_for_row(sealed_row, table.c.secret, "secret data")

        sqlite_session.execute(insert(table).values(id=sealed_row.id, secret=copied_cell))
        sqlite_session.execute(
            insert(table).values(id=literal(sealed_row.id.hex.upper(), String), secret=copied_cell)
        )

        with pytest.raises(
            ValueError, match=r"main\.uuid_keyed_rows\.id is a UUID primary key stored as text"
        ):
            sqlite_session.execute(select(UuidKeyedRow)).scalars().all()

    def test_text_stored_uuid_key_refused_on_refresh(self, sqlite_session: Session):
        """Test that refreshing a stored row whose UUID key the database stores as text is refused."""

        stored = UuidKeyedRow(id=uuid.uuid4())

        sqlite_session.execute(insert(UuidKeyedRow.__table__).values(id=stored.id))
        make_transient_to_detached(stored)
        sqlite_session.add(stored)

        with pytest.raises(
            ValueError, match=r"main\.uuid_keyed_rows\.id is a UUID primary key stored as text"
        ):
            sqlite_session.refresh(stored)

    @pytest.mark.parametrize(
        ("key_type", "message"),
        [
            (Numeric(10, 2), "is a primary key of type"),
            (DateTime(timezone=True), "is a primary key of type"),
            (CHAR(8), "is a primary key of type"),
            (Uuid(native_uuid=False), "is a UUID primary key stored as text"),
        ],
        ids=["numeric", "datetime", "char", "text-uuid"],
    )
    def test_unreadable_key_type_refused(self, key_type: TypeEngine[object], message: str):
        """Test that a row-bound mapping refuses a primary key whose values can read back changed."""

        class KeyTypeBase(DeclarativeBase):
            """Declarative base holding only the mapping under test."""

        class KeyTypeRow(KeyTypeBase, DeferredDecryptMixin):
            """Row-bound row keyed by the type under test."""

            __tablename__ = "key_type_rows"
            __table_args__ = {"schema": "main"}

            id: Mapped[object] = mapped_column(key_type, primary_key=True)
            secret: Mapped[str | None] = mapped_column(
                SQLAlchemyEncryptedValue(row_bound=True), nullable=True, default=None
            )

        try:
            with pytest.raises(ValueError, match=rf"main\.key_type_rows\.id {message}"):
                KeyTypeBase.registry.configure()
        finally:
            KeyTypeBase.registry.dispose()
