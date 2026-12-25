import importlib
import subprocess
import sys

import pytest

from pydantic_encryption.integrations.sqlalchemy import finalize_sqlalchemy_session
from pydantic_encryption.lazy import require_optional_dependency
from tests.unit.utils import BLOCKED_SQLALCHEMY_IMPORT_SCRIPT


class TestLazyImports:
    """Test the optional dependencies and submodules that are imported only when first needed."""

    @pytest.mark.parametrize(
        "module",
        [
            "async_bridge",
            "binary",
            "blind_index",
            "bulk",
            "deferred",
            "descriptor",
            "encryption",
            "hashing",
            "state",
        ],
    )
    def test_integration_without_sqlalchemy_names_extra(self, module: str):
        """Test that importing any integration module without SQLAlchemy names the extra that provides it."""

        result = subprocess.run(
            [sys.executable, "-c", BLOCKED_SQLALCHEMY_IMPORT_SCRIPT.format(module=module)],
            capture_output=True,
            text=True,
            check=False,
        )

        assert result.returncode == 0, result.stderr

    def test_absent_dependency_names_extra_to_install(self):
        """Test that a missing module raises an error naming the extra that provides it."""

        with pytest.raises(ImportError, match=r"pydantic-encryption\[imaginary\]"):
            require_optional_dependency("no_such_module_exists", "imaginary")

    @pytest.mark.parametrize(
        ("package", "attribute"),
        [
            ("pydantic_encryption.adapters.encryption", "aws"),
            ("pydantic_encryption.integrations", "sqlalchemy"),
        ],
        ids=["aws-backend", "sqlalchemy-integration"],
    )
    def test_submodule_imports_on_first_read(
        self, package: str, attribute: str, monkeypatch: pytest.MonkeyPatch
    ):
        """Test that reading a lazy submodule imports it rather than recurring into the lookup."""

        module = importlib.import_module(package)
        monkeypatch.delattr(module, attribute, raising=False)

        assert getattr(module, attribute).__name__ == f"{package}.{attribute}"

    def test_top_level_helper_resolves_lazily(self, monkeypatch: pytest.MonkeyPatch):
        """Test that the package exports the SQLAlchemy finalize helper, importing it on first read."""

        package = importlib.import_module("pydantic_encryption")
        monkeypatch.delitem(package.__dict__, "finalize_sqlalchemy_session", raising=False)

        assert "finalize_sqlalchemy_session" in package.__all__
        assert package.finalize_sqlalchemy_session is finalize_sqlalchemy_session

    @pytest.mark.parametrize(
        "package",
        ["pydantic_encryption.adapters.encryption", "pydantic_encryption.integrations"],
        ids=["backends", "integrations"],
    )
    def test_unknown_attribute_refused(self, package: str):
        """Test that reading a submodule that does not exist raises rather than importing something."""

        with pytest.raises(AttributeError, match="no attribute"):
            importlib.import_module(package).__getattr__("mystery")
