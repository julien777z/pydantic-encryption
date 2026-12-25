from collections.abc import Callable, Coroutine
from typing import Never, ParamSpec, TypeVar

from sqlalchemy.util import await_only
from sqlalchemy.util.concurrency import in_greenlet

P = ParamSpec("P")
T = TypeVar("T")


def run_async_or_sync(
    async_fn: Callable[P, Coroutine[object, Never, T]],
    sync_fn: Callable[P, T],
    *args: P.args,
    **kwargs: P.kwargs,
) -> T:
    """Call ``async_fn`` through SQLAlchemy's greenlet bridge, or ``sync_fn`` outside a greenlet."""

    if in_greenlet():
        return await_only(async_fn(*args, **kwargs))

    return sync_fn(*args, **kwargs)
