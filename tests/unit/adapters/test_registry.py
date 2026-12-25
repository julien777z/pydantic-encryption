import pytest

from pydantic_encryption.adapters import registry
from pydantic_encryption.adapters.blind_index.hmac_sha256 import HMACSHA256Adapter
from pydantic_encryption.adapters.encryption.aws import AWSAdapter
from pydantic_encryption.adapters.encryption.fernet import FernetAdapter
from pydantic_encryption.config import settings
from pydantic_encryption.types import BlindIndexMethod, EncryptionMethod


class TestRegistry:
    """Test how the registry resolves the adapter serving each encryption and blind index method."""

    def test_registered_backend_returned(self, empty_registry: None):
        """Test that an eagerly registered backend is returned."""

        registry.register_encryption_backend(EncryptionMethod.FERNET, FernetAdapter)

        assert registry.get_encryption_backend(EncryptionMethod.FERNET) is FernetAdapter

    def test_aws_backend_loaded_on_first_use(self, empty_registry: None):
        """Test that the AWS adapter is imported when first asked for, then kept."""

        assert registry.get_encryption_backend(EncryptionMethod.AWS) is AWSAdapter
        assert registry.encryption_backends == {EncryptionMethod.AWS: AWSAdapter}

    def test_registered_aws_backend_replaces_default(self, empty_registry: None):
        """Test that a backend registered for AWS serves it instead of the packaged adapter."""

        registry.register_encryption_backend(EncryptionMethod.AWS, FernetAdapter)

        assert registry.get_encryption_backend(EncryptionMethod.AWS) is FernetAdapter

    def test_unregistered_method_refused(self, empty_registry: None):
        """Test that a method with no backend raises."""

        with pytest.raises(ValueError, match="No encryption backend registered"):
            registry.get_encryption_backend(EncryptionMethod.FERNET)

    def test_configured_backend_follows_setting(self):
        """Test that the configured backend is the one ENCRYPTION_METHOD names."""

        assert registry.configured_encryption_backend() is FernetAdapter

    def test_unset_method_refused(self, monkeypatch: pytest.MonkeyPatch):
        """Test that resolving the configured backend raises when ENCRYPTION_METHOD is unset."""

        monkeypatch.setattr(settings, "ENCRYPTION_METHOD", None)

        with pytest.raises(ValueError, match="ENCRYPTION_METHOD must be set"):
            registry.configured_encryption_backend()

    def test_registered_blind_index_backend_returned(self):
        """Test that a registered blind index backend is returned."""

        assert registry.get_blind_index_backend(BlindIndexMethod.HMAC_SHA256) is HMACSHA256Adapter

    def test_unregistered_blind_index_method_refused(self, monkeypatch: pytest.MonkeyPatch):
        """Test that a blind index method with no registered backend raises."""

        monkeypatch.setattr(registry, "blind_index_backends", {})

        with pytest.raises(ValueError, match="No blind index backend registered"):
            registry.get_blind_index_backend(BlindIndexMethod.HMAC_SHA256)
