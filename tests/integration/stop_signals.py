import signal
from collections.abc import Iterator
from contextlib import contextmanager
from types import FrameType
from typing import Final

STOP_SIGNALS: Final[tuple[signal.Signals, ...]] = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)


def ignore_stop_signals() -> None:
    """Ignore every signal that asks the run to stop."""

    for stop_signal in STOP_SIGNALS:
        signal.signal(stop_signal, signal.SIG_IGN)


def interrupt_once(signum: int, frame: FrameType | None) -> None:
    """Interrupt the run on its first stop signal and ignore the ones after it."""

    ignore_stop_signals()

    raise KeyboardInterrupt


def interrupt_on_stop_signals() -> None:
    """Interrupt the run on any stop signal it was not started to ignore."""

    for stop_signal in STOP_SIGNALS:
        if signal.getsignal(stop_signal) is not signal.SIG_IGN:
            signal.signal(stop_signal, interrupt_once)


@contextmanager
def hold_stop_signals() -> Iterator[None]:
    """Deliver stop signals only once the block has finished."""

    signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)

    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP_SIGNALS)
