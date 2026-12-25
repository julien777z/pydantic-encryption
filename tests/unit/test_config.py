import threading
from pathlib import Path

import pytest
from pydantic import ValidationError

from pydantic_encryption.config import AES_GCM_RANDOM_NONCE_LIMIT, Settings
from pydantic_encryption.types import EncryptionMethod
from tests.models.kms import KMS_DECRYPT_KEY_ARN, KMS_ENCRYPT_KEY_ARN, KMS_KEY_ARN, KMS_REGION


@pytest.mark.usefixtures("isolated_settings_environment")
class TestSettings:
    """Test which settings combinations are accepted, and the reason each refused one gives."""

    @pytest.mark.parametrize(
        ("global_key", "encrypt_key", "decrypt_key"),
        [
            (KMS_KEY_ARN, None, None),
            (None, KMS_ENCRYPT_KEY_ARN, KMS_DECRYPT_KEY_ARN),
            (None, None, KMS_DECRYPT_KEY_ARN),
            (None, None, None),
        ],
        ids=["global-only", "separate-pair", "decrypt-only", "none"],
    )
    def test_valid_key_combination(
        self, global_key: str | None, encrypt_key: str | None, decrypt_key: str | None
    ):
        """Test that an accepted combination of key ARNs is kept as given."""

        settings = Settings(
            AWS_KMS_KEY_ARN=global_key,
            AWS_KMS_ENCRYPT_KEY_ARN=encrypt_key,
            AWS_KMS_DECRYPT_KEY_ARN=decrypt_key,
            AWS_KMS_REGION=KMS_REGION,
        )

        assert (
            settings.AWS_KMS_KEY_ARN,
            settings.AWS_KMS_ENCRYPT_KEY_ARN,
            settings.AWS_KMS_DECRYPT_KEY_ARN,
        ) == (
            global_key,
            encrypt_key,
            decrypt_key,
        )

    @pytest.mark.parametrize(
        ("global_key", "encrypt_key", "decrypt_key", "message"),
        [
            (
                None,
                KMS_ENCRYPT_KEY_ARN,
                None,
                "AWS_KMS_ENCRYPT_KEY_ARN requires AWS_KMS_DECRYPT_KEY_ARN",
            ),
            (
                KMS_KEY_ARN,
                KMS_ENCRYPT_KEY_ARN,
                None,
                "Cannot specify AWS_KMS_KEY_ARN together with",
            ),
            (
                KMS_KEY_ARN,
                None,
                KMS_DECRYPT_KEY_ARN,
                "Cannot specify AWS_KMS_KEY_ARN together with",
            ),
            (
                KMS_KEY_ARN,
                KMS_ENCRYPT_KEY_ARN,
                KMS_DECRYPT_KEY_ARN,
                "Cannot specify AWS_KMS_KEY_ARN together with",
            ),
        ],
        ids=["encrypt-only", "global-with-encrypt", "global-with-decrypt", "all-three"],
    )
    def test_invalid_key_combination(
        self, global_key: str | None, encrypt_key: str | None, decrypt_key: str | None, message: str
    ):
        """Test that a contradictory combination of key ARNs is refused with its reason."""

        with pytest.raises(ValidationError, match=message):
            Settings(
                AWS_KMS_KEY_ARN=global_key,
                AWS_KMS_ENCRYPT_KEY_ARN=encrypt_key,
                AWS_KMS_DECRYPT_KEY_ARN=decrypt_key,
                AWS_KMS_REGION=KMS_REGION,
            )

    def test_aws_without_credentials_refused(self):
        """Test that the AWS method without region and credentials is refused."""

        with pytest.raises(ValidationError, match="AWS KMS requires"):
            Settings(ENCRYPTION_METHOD=EncryptionMethod.AWS, AWS_KMS_KEY_ARN=KMS_KEY_ARN)

    def test_aws_with_credentials_accepted(self):
        """Test that the AWS method with a key, region and credentials is accepted."""

        settings = Settings(
            ENCRYPTION_METHOD=EncryptionMethod.AWS,
            AWS_KMS_KEY_ARN=KMS_KEY_ARN,
            AWS_KMS_REGION=KMS_REGION,
            AWS_KMS_ACCESS_KEY_ID="test-access",
            AWS_KMS_SECRET_ACCESS_KEY="test-secret",
        )

        assert settings.ENCRYPTION_METHOD is EncryptionMethod.AWS

    def test_fernet_without_key_refused(self):
        """Test that the Fernet method without an encryption key is refused."""

        with pytest.raises(ValidationError, match="ENCRYPTION_KEY"):
            Settings(ENCRYPTION_METHOD=EncryptionMethod.FERNET)

    def test_fernet_with_key_accepted(self):
        """Test that the Fernet method with an encryption key is accepted."""

        settings = Settings(ENCRYPTION_METHOD=EncryptionMethod.FERNET, ENCRYPTION_KEY="test-key")

        assert settings.ENCRYPTION_METHOD is EncryptionMethod.FERNET

    def test_data_key_uses_at_nonce_limit_accepted(self):
        """Test that a data key may seal as many values as random AES-GCM nonces safely allow."""

        settings = Settings(AWS_KMS_DATA_KEY_MAX_USES=AES_GCM_RANDOM_NONCE_LIMIT)

        assert settings.AWS_KMS_DATA_KEY_MAX_USES == AES_GCM_RANDOM_NONCE_LIMIT

    def test_data_key_uses_past_nonce_limit_refused(self):
        """Test that a data key sealing more values than random AES-GCM nonces safely allow is refused."""

        with pytest.raises(ValidationError, match="AWS_KMS_DATA_KEY_MAX_USES"):
            Settings(AWS_KMS_DATA_KEY_MAX_USES=AES_GCM_RANDOM_NONCE_LIMIT + 1)

    @pytest.mark.parametrize(
        "setting", ["AWS_KMS_DATA_KEY_MAX_AGE_SECONDS", "AWS_KMS_UNWRAPPED_KEY_MAX_AGE_SECONDS"]
    )
    def test_key_lifetime_past_timer_limit_refused(self, setting: str):
        """Test that a key lifetime longer than a timer can wait is refused rather than stopping expiry."""

        with pytest.raises(ValidationError, match=setting):
            Settings.model_validate({setting: threading.TIMEOUT_MAX * 2})

    @pytest.mark.parametrize(
        "setting",
        [
            "ENCRYPTION_KEY",
            "BLIND_INDEX_SECRET_KEY",
            "AWS_KMS_ACCESS_KEY_ID",
            "AWS_KMS_SECRET_ACCESS_KEY",
        ],
    )
    def test_credential_kept_out_of_output(self, setting: str):
        """Test that neither the settings' repr nor a refusal shows a credential."""

        with pytest.raises(ValidationError) as refused:
            Settings.model_validate({setting: "sample-credential", "AWS_KMS_ENCRYPT_KEY_ARN": KMS_KEY_ARN})

        assert "sample-credential" not in repr(Settings.model_validate({setting: "sample-credential"}))
        assert "sample-credential" not in str(refused.value)

    def test_local_dotenv_file_wins(self, tmp_path: Path):
        """Test that a value in .env.local takes precedence over the same one in .env."""

        (tmp_path / ".env").write_text("AWS_KMS_REGION=shared-region")

        (tmp_path / ".env.local").write_text("AWS_KMS_REGION=local-region")

        assert Settings().AWS_KMS_REGION == "local-region"
