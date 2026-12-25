from pydantic_encryption.adapters.base import encode_text
from pydantic_encryption.adapters.registry import get_blind_index_backend
from pydantic_encryption.config import settings
from pydantic_encryption.normalization import NormalizationFlags, normalize_value
from pydantic_encryption.types import BlindIndexMethod, BlindIndexValue


def resolve_blind_index_key(key: str | bytes | None) -> bytes:
    """Return ``key``, or BLIND_INDEX_SECRET_KEY, as bytes, refusing a missing or blank one."""

    resolved = settings.BLIND_INDEX_SECRET_KEY if key is None else key

    if not resolved:
        raise ValueError("BLIND_INDEX_SECRET_KEY must be set to compute a blind index.")

    return encode_text(resolved)


def make_blind_index(
    value: str | bytes,
    *,
    method: BlindIndexMethod,
    salt: bytes | None = None,
    strip_whitespace: bool = False,
    strip_non_characters: bool = False,
    strip_non_digits: bool = False,
    strip_trailing_punctuation: bool = False,
    normalize_to_lowercase: bool = False,
    normalize_to_uppercase: bool = False,
    key: str | bytes | None = None,
) -> BlindIndexValue:
    """Compute a deterministic, optionally per-row-salted blind index for a value."""

    if isinstance(value, BlindIndexValue):
        return value

    flags = NormalizationFlags(
        strip_whitespace=strip_whitespace,
        strip_non_characters=strip_non_characters,
        strip_non_digits=strip_non_digits,
        strip_trailing_punctuation=strip_trailing_punctuation,
        normalize_to_lowercase=normalize_to_lowercase,
        normalize_to_uppercase=normalize_to_uppercase,
    )

    normalized = normalize_value(value, flags)
    key_bytes = resolve_blind_index_key(key)

    return get_blind_index_backend(method).compute_blind_index(normalized, key_bytes, salt=salt)
