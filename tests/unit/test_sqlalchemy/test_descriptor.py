import warnings
from unittest.mock import patch

import pytest
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select
from sqlalchemy.orm import Session

from pydantic_encryption.integrations.sqlalchemy.descriptor import DecryptOnAccessDescriptor
from pydantic_encryption.types import EncryptedValue
from tests.models.records import SampleRecord
from tests.unit.test_sqlalchemy.tables import DataclassRow, Member, RenamedColumnRow, SecretRow
from tests.unit.test_sqlalchemy.utils import encrypt_through_column


class TestDecryptOnAccessDescriptor:
    """Test the descriptor that decrypts an encrypted attribute when it is read."""

    def test_class_access_returns_instrumented_attribute(self, sample: SampleRecord):
        """Test that reading the attribute from the class returns SQLAlchemy's attribute for queries."""

        attribute = Member.label
        statement = select(Member).where(Member.label == sample.label)

        assert not isinstance(attribute, DecryptOnAccessDescriptor)
        assert attribute.key == "label"
        assert "label" in str(statement.compile())

    def test_assignment_stores_on_row_state(self, sample: SampleRecord):
        """Test that assigning through the descriptor stores the value on the row's state."""

        member = Member(id=sample.id)
        member.label = sample.label

        assert sa_inspect(member).dict["label"] == sample.label

    def test_deletion_removes_from_row_state(self, sample: SampleRecord):
        """Test that deleting through the descriptor removes the value from the row's state."""

        member = Member.from_sample(sample)

        del member.label

        assert "label" not in sa_inspect(member).dict

    def test_detached_read_decrypts_only_that_column(self, sample: SampleRecord):
        """Test that reading one column of a detached row decrypts it in place, leaving siblings sealed."""

        member = Member.from_sample(sample)

        assert member.label == sample.label
        assert sa_inspect(member).dict["label"] == sample.label
        assert isinstance(sa_inspect(member).dict["caption"], EncryptedValue)

    def test_plaintext_reads_unchanged(self, sample: SampleRecord):
        """Test that values that are not ciphertext read back as they are."""

        member = Member(id=sample.id, label=sample.label, caption=None)

        assert (member.id, member.label, member.caption) == (sample.id, sample.label, None)

    def test_session_read_outside_greenlet_decrypts_synchronously(self, sample: SampleRecord):
        """Test that a session row read outside a greenlet decrypts synchronously, leaving no coroutine."""

        member = Member.from_sample(sample)

        with (
            patch(
                "pydantic_encryption.integrations.sqlalchemy.descriptor.object_session",
                return_value=Session(),
            ),
            warnings.catch_warnings(record=True) as caught,
        ):
            warnings.simplefilter("always")

            assert member.label == sample.label

        assert not any("never awaited" in str(warning.message).lower() for warning in caught)

    def test_renamed_column_decrypts_on_read(self, sqlite_session: Session):
        """Test that reading an attribute stored under another column name returns its plaintext."""

        sqlite_session.add(RenamedColumnRow(id=1, secret="secret data"))
        sqlite_session.commit()
        sqlite_session.expunge_all()

        row = sqlite_session.get(RenamedColumnRow, 1)

        assert row is not None
        assert row.secret == "secret data"

    @pytest.mark.parametrize("read", ["own", "sibling"])
    def test_read_keeps_assigned_ciphertext(self, sqlite_session: Session, read: str):
        """Test that ciphertext assigned to a loaded row is stored, though a read decrypts it before the flush."""

        sqlite_session.add_all([SecretRow(id=1, secret="first"), SecretRow(id=2, secret="second")])
        sqlite_session.commit()

        sqlite_session.expunge_all()

        rows = sqlite_session.scalars(select(SecretRow).order_by(SecretRow.id)).all()
        rows[0].secret = encrypt_through_column(SecretRow.__table__.c.secret, "replaced")

        assert rows[0 if read == "own" else 1].secret == ("replaced" if read == "own" else "second")

        sqlite_session.commit()

        sqlite_session.expunge_all()

        reloaded = sqlite_session.get(SecretRow, 1)

        assert reloaded is not None
        assert reloaded.secret == "replaced"

    def test_unhashable_rows_decrypt_on_read(self, sqlite_session: Session):
        """Test that rows mapped as dataclasses, which cannot be hashed, load and decrypt together on read."""

        sqlite_session.add_all([DataclassRow(id=1, secret="first"), DataclassRow(id=2, secret="second")])
        sqlite_session.commit()

        sqlite_session.expunge_all()

        rows = sqlite_session.scalars(select(DataclassRow).order_by(DataclassRow.id)).all()

        assert rows[0].secret == "first"
        assert sa_inspect(rows[1]).dict["secret"] == "second"
