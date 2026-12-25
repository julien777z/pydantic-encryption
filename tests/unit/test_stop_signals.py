import subprocess
import sys
from pathlib import Path
from signal import Signals

import pytest

from tests.stop_signals import STOP_SIGNALS
from tests.unit.utils import STOPPED_RUN_MODULE


class TestStopSignals:
    """Test that a run told to stop still removes what it started."""

    @pytest.mark.parametrize("stop_signal", STOP_SIGNALS)
    @pytest.mark.parametrize("stops_at", ["test", "teardown", "removal"])
    def test_stopped_run_cleans_up(
        self, pytestconfig: pytest.Config, tmp_path: Path, stop_signal: Signals, stops_at: str
    ):
        """Test that a run stopped at any point runs its cleanup, though signals keep arriving."""

        module = tmp_path / "test_stopped.py"
        module.write_text(STOPPED_RUN_MODULE.format(stop_signal=stop_signal.name, stops_at=stops_at))

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-s",
                "-p",
                "tests.conftest",
                "-p",
                "no:cacheprovider",
                str(module),
            ],
            capture_output=True,
            text=True,
            cwd=pytestconfig.rootpath,
            check=False,
        )

        assert "resource removed" in result.stdout, result.stdout + result.stderr
