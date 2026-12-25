import pytest
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from pydantic_encryption import finalize_sqlalchemy_session
from pydantic_encryption.integrations.sqlalchemy.state import PENDING_DECRYPT_KEY
from pydantic_encryption.types import EncryptedValue
from tests.integration.database.tables import KeyedRecord, Record


class TestIntegrationAsyncFinalizeSession:
    """Test finalize_sqlalchemy_session against a real Postgres AsyncSession."""

    @pytest.mark.asyncio
    async def test_finalize_decrypts_pending_and_commits(
        self,
        async_session: AsyncSession,
        db_session: Session,
    ):
        """Test that finalizing drains the pending bucket and ends the transaction."""

        db_session.add(Record(name="async_finalize_commit", note="sample finalize note", password="pass123"))
        db_session.commit()

        result = await async_session.execute(select(Record).where(Record.name == "async_finalize_commit"))
        sample = result.scalar_one()

        assert isinstance(sa_inspect(sample).dict["note"], EncryptedValue)
        assert async_session.in_transaction()

        await finalize_sqlalchemy_session(async_session)

        assert sa_inspect(sample).dict["note"] == "sample finalize note"
        assert PENDING_DECRYPT_KEY not in async_session.info
        assert not async_session.in_transaction()

    @pytest.mark.asyncio
    async def test_finalize_is_safe_on_fresh_session(self, async_session: AsyncSession):
        """Test that finalizing an untouched session commits nothing and raises nothing."""

        assert not async_session.in_transaction()

        await finalize_sqlalchemy_session(async_session)

        assert not async_session.in_transaction()
        assert PENDING_DECRYPT_KEY not in async_session.info

    @pytest.mark.asyncio
    async def test_finalize_descriptor_returns_cached_plaintext_after_drain(
        self,
        async_session: AsyncSession,
        db_session: Session,
    ):
        """Test that a descriptor read returns cached plaintext once the drain has committed."""

        db_session.add(Record(name="async_finalize_cache", note="sample cache note", password="pass123"))
        db_session.commit()

        result = await async_session.execute(select(Record).where(Record.name == "async_finalize_cache"))
        sample = result.scalar_one()

        await finalize_sqlalchemy_session(async_session)

        assert not async_session.in_transaction()
        assert sample.note == "sample cache note"
        assert sample.name == "async_finalize_cache"
        assert not async_session.in_transaction()

    @pytest.mark.asyncio
    async def test_row_bound_cell_opened(self, async_session: AsyncSession, db_session: Session):
        """Test that a row-bound cell keyed by a native UUID loads and opens through an async session."""

        written = KeyedRecord(secret="sample row-bound note")

        db_session.add(written)
        db_session.commit()

        result = await async_session.execute(select(KeyedRecord).where(KeyedRecord.id == written.id))
        loaded = result.scalar_one()

        await finalize_sqlalchemy_session(async_session)

        assert sa_inspect(loaded).dict["secret"] == "sample row-bound note"
