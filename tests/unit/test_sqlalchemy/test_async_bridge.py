import pytest
from sqlalchemy.exc import MissingGreenlet
from sqlalchemy.util import greenlet_spawn

from pydantic_encryption.integrations.sqlalchemy.async_bridge import run_async_or_sync


async def run_async(value: str) -> str:
    """Return the value marked as run asynchronously."""

    return f"async {value}"


async def fail_async(value: str) -> str:
    """Fail as a backend that reaches for a greenlet of its own does."""

    raise MissingGreenlet(value)


def run_sync(value: str) -> str:
    """Return the value marked as run synchronously."""

    return f"sync {value}"


class TestRunAsyncOrSync:
    """Test which form of an operation runs inside and outside SQLAlchemy's greenlet."""

    def test_sync_form_runs_outside_greenlet(self):
        """Test that the sync form runs when no greenlet is there to await in."""

        assert run_async_or_sync(run_async, run_sync, "sample") == "sync sample"

    async def test_async_form_runs_inside_greenlet(self):
        """Test that the async form is awaited inside a greenlet."""

        assert await greenlet_spawn(run_async_or_sync, run_async, run_sync, "sample") == "async sample"

    async def test_async_failure_raised(self):
        """Test that a missing greenlet inside the async form is raised, not retried synchronously."""

        with pytest.raises(MissingGreenlet, match="sample"):
            await greenlet_spawn(run_async_or_sync, fail_async, run_sync, "sample")
