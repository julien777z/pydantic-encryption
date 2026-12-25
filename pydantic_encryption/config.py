import threading
from typing import Annotated, ClassVar, Final, Self, TypeAlias

from pydantic import Field, PositiveFloat, PositiveInt, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from pydantic_encryption.types import EncryptionMethod

AES_GCM_RANDOM_NONCE_LIMIT: Final[int] = 2**32

KeyLifetimeSeconds: TypeAlias = Annotated[PositiveFloat, Field(le=threading.TIMEOUT_MAX)]


class Settings(BaseSettings):
    """Environment-driven configuration for the package."""

    ENCRYPTION_KEY: str | None = Field(default=None, repr=False)

    AWS_KMS_KEY_ARN: str | None = None
    AWS_KMS_ENCRYPT_KEY_ARN: str | None = None
    AWS_KMS_DECRYPT_KEY_ARN: str | None = None
    AWS_KMS_REGION: str | None = None
    AWS_KMS_ACCESS_KEY_ID: str | None = Field(default=None, repr=False)
    AWS_KMS_SECRET_ACCESS_KEY: str | None = Field(default=None, repr=False)
    AWS_KMS_CONNECT_TIMEOUT_SECONDS: PositiveFloat = 2
    AWS_KMS_READ_TIMEOUT_SECONDS: PositiveFloat = 5
    AWS_KMS_MAX_ATTEMPTS: PositiveInt = 2
    AWS_KMS_DATA_KEY_MAX_AGE_SECONDS: KeyLifetimeSeconds = 300
    AWS_KMS_DATA_KEY_MAX_USES: Annotated[PositiveInt, Field(le=AES_GCM_RANDOM_NONCE_LIMIT)] = 1000
    AWS_KMS_UNWRAPPED_KEY_CACHE_SIZE: PositiveInt = 512
    AWS_KMS_UNWRAPPED_KEY_MAX_AGE_SECONDS: KeyLifetimeSeconds = 300
    AWS_KMS_MAX_IN_FLIGHT_UNWRAPS: PositiveInt = 512

    BLIND_INDEX_SECRET_KEY: str | None = Field(default=None, repr=False)

    ENCRYPTION_METHOD: EncryptionMethod | None = None

    def require_aws_kms_access(self) -> tuple[str, str, str]:
        """Return the KMS region, access key ID and secret key, refusing an incomplete KMS configuration."""

        has_key = self.AWS_KMS_KEY_ARN or self.AWS_KMS_ENCRYPT_KEY_ARN or self.AWS_KMS_DECRYPT_KEY_ARN

        if not (
            has_key and self.AWS_KMS_REGION and self.AWS_KMS_ACCESS_KEY_ID and self.AWS_KMS_SECRET_ACCESS_KEY
        ):
            raise ValueError(
                "AWS KMS requires AWS_KMS_REGION, AWS_KMS_ACCESS_KEY_ID, "
                "AWS_KMS_SECRET_ACCESS_KEY, and at least one key ARN "
                "(AWS_KMS_KEY_ARN, AWS_KMS_ENCRYPT_KEY_ARN, or AWS_KMS_DECRYPT_KEY_ARN) to be set."
            )

        return self.AWS_KMS_REGION, self.AWS_KMS_ACCESS_KEY_ID, self.AWS_KMS_SECRET_ACCESS_KEY

    @model_validator(mode="after")
    def validate_encryption_settings(self) -> Self:
        """Refuse contradictory or incomplete encryption settings."""

        global_key = self.AWS_KMS_KEY_ARN
        encrypt_key = self.AWS_KMS_ENCRYPT_KEY_ARN
        decrypt_key = self.AWS_KMS_DECRYPT_KEY_ARN

        if global_key and (encrypt_key or decrypt_key):
            raise ValueError(
                "Cannot specify AWS_KMS_KEY_ARN together with "
                "AWS_KMS_ENCRYPT_KEY_ARN or AWS_KMS_DECRYPT_KEY_ARN. "
                "Use either the global key or separate encrypt/decrypt keys."
            )

        if encrypt_key and not decrypt_key:
            raise ValueError(
                "AWS_KMS_ENCRYPT_KEY_ARN requires AWS_KMS_DECRYPT_KEY_ARN to be set. "
                "You can specify decrypt key alone for read-only scenarios, "
                "but encrypt key requires a corresponding decrypt key."
            )

        if self.ENCRYPTION_METHOD is EncryptionMethod.AWS:
            self.require_aws_kms_access()

        if self.ENCRYPTION_METHOD is EncryptionMethod.FERNET and not self.ENCRYPTION_KEY:
            raise ValueError("ENCRYPTION_METHOD=fernet requires ENCRYPTION_KEY to be set.")

        return self

    model_config: ClassVar[SettingsConfigDict] = SettingsConfigDict(
        env_file=[".env", ".env.local"],
        case_sensitive=False,
        extra="ignore",
        hide_input_in_errors=True,
    )


settings: Settings = Settings()
