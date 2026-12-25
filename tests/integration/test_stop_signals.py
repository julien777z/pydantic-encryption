import subprocess
import sys
import textwrap
from pathlib import Path
from signal import Signals
from typing import Final

import pytest

from tests.integration.stop_signals import STOP_SIGNALS

STOPPED_RUN_MODULE: Final[str] = textwrap.dedent("""
    import os
    import signal

    import pytest

    from tests.integration.stop_signals import ignore_stop_signals, interrupt_on_stop_signals

    STOPS_AT = "{stops_at}"


    def stop_at(point):
        if point == STOPS_AT:
            os.kill(os.getpid(), signal.{stop_signal})


    def remove():
        ignore_stop_signals()
        stop_at("removal")
        os.kill(os.getpid(), signal.{stop_signal})
        print("resource removed")


    @pytest.fixture(scope="session")
    def resource(pytestconfig):
        interrupt_on_stop_signals()
        pytestconfig.add_cleanup(remove)


    @pytest.fixture(scope="session")
    def dependent(resource):
        yield

        stop_at("teardown")


    def test_stopped(dependent):
        stop_at("test")
    """)


class TestStopSignals:
    """Test that a run told to stop still removes what it started."""

    @pytest.mark.parametrize("stop_signal", STOP_SIGNALS)
    @pytest.mark.parametrize(
        ("stops_at", "exit_code"),
        [
            ("test", pytest.ExitCode.INTERRUPTED),
            ("teardown", pytest.ExitCode.INTERRUPTED),
            ("removal", pytest.ExitCode.OK),
        ],
        ids=["test", "teardown", "removal"],
    )
    def test_stopped_run_cleans_up(
        self,
        pytestconfig: pytest.Config,
        tmp_path: Path,
        stop_signal: Signals,
        stops_at: str,
        exit_code: pytest.ExitCode,
    ):
        """Test that a run stops on the first signal, and cleans up though signals keep arriving."""

        module = tmp_path / "test_stopped.py"
        module.write_text(STOPPED_RUN_MODULE.format(stop_signal=stop_signal.name, stops_at=stops_at))

        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-s", "-p", "no:cacheprovider", str(module)],
            capture_output=True,
            text=True,
            cwd=pytestconfig.rootpath,
            check=False,
        )

        assert result.returncode == exit_code, result.stdout + result.stderr
        assert "resource removed" in result.stdout
