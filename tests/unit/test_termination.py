import subprocess
import sys
from pathlib import Path

import pytest

from tests.unit.utils import TERMINATED_RUN_MODULE


class TestTermination:
    """Test how the suite stops when its process is terminated."""

    def test_terminated_run_tears_down(self, pytestconfig: pytest.Config, tmp_path: Path):
        """Test that a terminated run removes its session fixtures, though the signal arrives twice."""

        module = tmp_path / "test_terminated.py"
        module.write_text(TERMINATED_RUN_MODULE)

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

        assert result.returncode == pytest.ExitCode.INTERRUPTED, result.stdout + result.stderr
        assert "resource removed" in result.stdout
