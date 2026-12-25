import signal
from collections.abc import AsyncIterator, Callable, Iterator
from fcntl import LOCK_EX, flock
from pathlib import Path
from tempfile import gettempdir
from typing import Final

import pytest
from pytest_docker.plugin import DockerComposeExecutor, Services
from sqlalchemy import Engine, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from tests.integration.database.tables import Base, Record

STACK_NAME: Final[str] = "pydantic-encryption-tests"
STACK_LOCK_PATH: Final[Path] = Path(gettempdir()) / f"{STACK_NAME}.lock"


@pytest.fixture(scope="session")
def docker_cleanup() -> list[str]:
    """Leave removing the stack to the project name's fixture."""

    return []


@pytest.fixture(scope="session")
def docker_compose_project_name(docker_compose_command: str, docker_compose_file: str) -> Iterator[str]:
    """Hold the one test stack for this run, removing what a killed run left and what this one starts."""

    stack = DockerComposeExecutor(docker_compose_command, docker_compose_file, STACK_NAME)

    with STACK_LOCK_PATH.open("w") as lock:
        flock(lock, LOCK_EX)
        stack.execute("down -v")

        yield STACK_NAME

        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        stack.execute("down -v")


@pytest.fixture(scope="session")
def sqlalchemy_connect_url() -> str:
    """Return the SQLAlchemy connection URL."""

    return "postgresql+psycopg2://admin:admin123@localhost:5432/pydantic_encryption"


@pytest.fixture(scope="session")
def async_sqlalchemy_connect_url(sqlalchemy_connect_url: str) -> str:
    """Return the asyncpg-flavoured connection URL for the same Postgres instance."""

    return sqlalchemy_connect_url.replace("postgresql+psycopg2://", "postgresql+asyncpg://", 1)


@pytest.fixture(scope="session")
def db_session(engine: Engine, docker_services: Services) -> Iterator[Session]:
    """Open a session against the docker-managed Postgres holding the integration tables."""

    Base.metadata.create_all(engine)

    session = sessionmaker(bind=engine)()

    yield session

    session.close()
    engine.dispose()


@pytest.fixture
async def async_engine(db_session: Session, async_sqlalchemy_connect_url: str) -> AsyncIterator[AsyncEngine]:
    """Create a per-test AsyncEngine against the docker-managed Postgres."""

    engine = create_async_engine(async_sqlalchemy_connect_url, poolclass=NullPool)

    yield engine

    await engine.dispose()


@pytest.fixture
async def async_session(async_engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    """Yield a fresh AsyncSession bound to the per-test AsyncEngine."""

    factory = async_sessionmaker(async_engine, expire_on_commit=False)

    async with factory() as session:
        yield session


@pytest.fixture
def store_record(db_session: Session) -> Callable[[Record], Record]:
    """Store records and return each as read back from the database."""

    def _build(sample: Record) -> Record:
        """Store one sample and read it back."""

        db_session.add(sample)
        db_session.commit()

        return db_session.scalars(select(Record).where(Record.id == sample.id)).one()

    return _build
