import signal
from types import FrameType
from typing import Final

STOP_SIGNALS: Final[tuple[signal.Signals, ...]] = (signal.SIGINT, signal.SIGTERM)


def ignore_stop_signals() -> None:
    """Ignore every signal that asks the run to stop."""

    for stop_signal in STOP_SIGNALS:
        signal.signal(stop_signal, signal.SIG_IGN)


def interrupt_once(signum: int, frame: FrameType | None) -> None:
    """Interrupt the run on its first stop signal and ignore the ones after it."""

    ignore_stop_signals()

    raise KeyboardInterrupt
