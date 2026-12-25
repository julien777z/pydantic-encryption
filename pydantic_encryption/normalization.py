import re
from typing import Final, TypedDict, overload

WHITESPACE_PATTERN: Final[re.Pattern[str]] = re.compile(r"\s+")
NON_LETTER_PATTERN: Final[re.Pattern[str]] = re.compile(r"[^a-zA-Z]")
NON_DIGIT_PATTERN: Final[re.Pattern[str]] = re.compile(r"[^0-9]")
TRAILING_PUNCTUATION_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?<!\s)\s++[.,]++(?=\s|$)|(?<![.,])[.,]++(?=\s|$)"
)


class NormalizationFlags(TypedDict, total=False):
    """Grouped string-normalization flags shared across blind index helpers."""

    strip_whitespace: bool
    strip_non_characters: bool
    strip_non_digits: bool
    strip_trailing_punctuation: bool
    normalize_to_lowercase: bool
    normalize_to_uppercase: bool


def validate_normalization_flags(flags: NormalizationFlags) -> None:
    """Reject mutually exclusive normalization flag combinations."""

    if flags.get("strip_non_characters") and flags.get("strip_non_digits"):
        raise ValueError("strip_non_characters and strip_non_digits cannot both be True.")

    if flags.get("normalize_to_lowercase") and flags.get("normalize_to_uppercase"):
        raise ValueError("normalize_to_lowercase and normalize_to_uppercase cannot both be True.")


@overload
def normalize_value(value: str, flags: NormalizationFlags) -> str: ...


@overload
def normalize_value(value: bytes, flags: NormalizationFlags) -> bytes: ...


@overload
def normalize_value(value: str | bytes, flags: NormalizationFlags) -> str | bytes: ...


def normalize_value(value: str | bytes, flags: NormalizationFlags) -> str | bytes:
    """Apply stripping and case normalization to text, given as a string or as UTF-8 bytes."""

    validate_normalization_flags(flags)

    if not any(flags.values()):
        return value

    if isinstance(value, bytes):
        return normalize_value(value.decode("utf-8"), flags).encode("utf-8")

    if flags.get("strip_whitespace"):
        value = WHITESPACE_PATTERN.sub(" ", value.strip())

    if flags.get("strip_non_characters"):
        value = NON_LETTER_PATTERN.sub("", value)

    if flags.get("strip_non_digits"):
        value = NON_DIGIT_PATTERN.sub("", value)

    if flags.get("strip_trailing_punctuation"):
        value = TRAILING_PUNCTUATION_PATTERN.sub("", value)

    if flags.get("normalize_to_lowercase"):
        value = value.lower()

    if flags.get("normalize_to_uppercase"):
        value = value.upper()

    return value
