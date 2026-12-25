import hashlib
import hmac

import pytest

from pydantic_encryption import make_blind_index
from pydantic_encryption.config import settings
from pydantic_encryption.types import BlindIndexMethod, BlindIndexValue

TEST_KEY = "unit-make-blind-index-key"
ORG_SALT = b"\x11" * 16
OTHER_SALT = b"\x22" * 16


class TestMakeBlindIndex:
    """Test the blind index computed for a value outside a model or column."""

    def test_returns_blind_index_value(self):
        """Test that the factory returns a 32-byte BlindIndexValue."""

        result = make_blind_index("test@example.com", method=BlindIndexMethod.HMAC_SHA256, key=TEST_KEY)

        assert isinstance(result, BlindIndexValue)
        assert len(result) == 32

    def test_unsalted_matches_manual_hmac(self):
        """Test that salt=None equals a plain HMAC-SHA256 over the value with no salt folded in."""

        expected = hmac.new(TEST_KEY.encode("utf-8"), b"test@example.com", hashlib.sha256).digest()
        result = make_blind_index("test@example.com", method=BlindIndexMethod.HMAC_SHA256, key=TEST_KEY)

        assert bytes(result) == expected

    def test_salted_differs_from_unsalted(self):
        """Test that providing a salt changes the output."""

        unsalted = make_blind_index("1234", method=BlindIndexMethod.HMAC_SHA256, key=TEST_KEY)
        salted = make_blind_index("1234", method=BlindIndexMethod.HMAC_SHA256, salt=ORG_SALT, key=TEST_KEY)

        assert salted != unsalted

    def test_same_value_and_salt_reproduce(self):
        """Test that the same (value, salt) pair is deterministic."""

        first = make_blind_index("1234", method=BlindIndexMethod.HMAC_SHA256, salt=ORG_SALT, key=TEST_KEY)
        second = make_blind_index("1234", method=BlindIndexMethod.HMAC_SHA256, salt=ORG_SALT, key=TEST_KEY)

        assert first == second

    def test_different_salts_differ(self):
        """Test that the same value under different salts yields different indices."""

        first = make_blind_index("1234", method=BlindIndexMethod.HMAC_SHA256, salt=ORG_SALT, key=TEST_KEY)
        second = make_blind_index("1234", method=BlindIndexMethod.HMAC_SHA256, salt=OTHER_SALT, key=TEST_KEY)

        assert first != second

    def test_normalization_applied_before_salting(self):
        """Test that normalization runs before the salt is folded in."""

        formatted = make_blind_index(
            "12-34",
            method=BlindIndexMethod.HMAC_SHA256,
            salt=ORG_SALT,
            strip_non_digits=True,
            key=TEST_KEY,
        )

        digits = make_blind_index(
            "1234",
            method=BlindIndexMethod.HMAC_SHA256,
            salt=ORG_SALT,
            strip_non_digits=True,
            key=TEST_KEY,
        )

        assert formatted == digits

    def test_strip_trailing_punctuation(self):
        """Test that the flag reaches the hash through the factory."""

        dotted = make_blind_index(
            "first second.",
            method=BlindIndexMethod.HMAC_SHA256,
            strip_trailing_punctuation=True,
            key=TEST_KEY,
        )

        plain = make_blind_index(
            "first second",
            method=BlindIndexMethod.HMAC_SHA256,
            strip_trailing_punctuation=True,
            key=TEST_KEY,
        )

        assert dotted == plain

    def test_salt_uses_length_prefixed_encoding(self):
        """Test that the salted HMAC folds in a length-tagged salt before the normalized value."""

        message = len(ORG_SALT).to_bytes(4, "big") + ORG_SALT + b"1234"
        expected = hmac.new(TEST_KEY.encode("utf-8"), message, hashlib.sha256).digest()
        result = make_blind_index(
            "12-34",
            method=BlindIndexMethod.HMAC_SHA256,
            salt=ORG_SALT,
            strip_non_digits=True,
            key=TEST_KEY,
        )

        assert bytes(result) == expected

    def test_variable_length_salts_do_not_collide(self):
        """Test that different (salt, value) pairs with the same naive concatenation stay distinct."""

        first = make_blind_index("34", method=BlindIndexMethod.HMAC_SHA256, salt=b"1", key=TEST_KEY)
        second = make_blind_index("4", method=BlindIndexMethod.HMAC_SHA256, salt=b"13", key=TEST_KEY)

        assert first != second

    def test_resolves_key_from_settings(self, monkeypatch: pytest.MonkeyPatch):
        """Test that the key defaults to BLIND_INDEX_SECRET_KEY when not passed."""

        monkeypatch.setattr(settings, "BLIND_INDEX_SECRET_KEY", TEST_KEY)

        from_settings = make_blind_index("test@example.com", method=BlindIndexMethod.HMAC_SHA256)
        explicit = make_blind_index("test@example.com", method=BlindIndexMethod.HMAC_SHA256, key=TEST_KEY)

        assert from_settings == explicit

    @pytest.mark.parametrize("key", [None, ""], ids=["unset", "blank"])
    def test_missing_key_raises(self, monkeypatch: pytest.MonkeyPatch, key: str | None):
        """Test that an unset or blank secret key is refused rather than indexing under an empty key."""

        monkeypatch.setattr(settings, "BLIND_INDEX_SECRET_KEY", key)

        with pytest.raises(ValueError, match="BLIND_INDEX_SECRET_KEY must be set"):
            make_blind_index("test@example.com", method=BlindIndexMethod.HMAC_SHA256)

    @pytest.mark.parametrize("key", ["", b""], ids=["text", "bytes"])
    def test_blank_explicit_key_refused(self, key: str | bytes):
        """Test that a blank key passed explicitly is refused rather than replaced by the setting."""

        with pytest.raises(ValueError, match="BLIND_INDEX_SECRET_KEY must be set"):
            make_blind_index("test@example.com", method=BlindIndexMethod.HMAC_SHA256, key=key)

    def test_bytes_normalized_as_text(self):
        """Test that flags apply to UTF-8 bytes as they do to the text they encode."""

        text, encoded = (
            make_blind_index(
                value, method=BlindIndexMethod.HMAC_SHA256, normalize_to_lowercase=True, key=TEST_KEY
            )
            for value in ("Sample", b"Sample")
        )

        assert text == encoded

    def test_unflagged_binary_indexed_as_given(self):
        """Test that bytes that are not text are indexed when no flag asks to normalize them."""

        expected = hmac.new(TEST_KEY.encode("utf-8"), b"\xff\xfe", hashlib.sha256).digest()

        assert make_blind_index(b"\xff\xfe", method=BlindIndexMethod.HMAC_SHA256, key=TEST_KEY) == expected

    def test_blind_index_value_passes_through(self):
        """Test that an already-computed BlindIndexValue is returned unchanged."""

        precomputed = make_blind_index(
            "1234", method=BlindIndexMethod.HMAC_SHA256, salt=ORG_SALT, key=TEST_KEY
        )

        again = make_blind_index(
            precomputed, method=BlindIndexMethod.HMAC_SHA256, salt=OTHER_SALT, key=TEST_KEY
        )

        assert again == precomputed

    def test_argon2_index_deterministic(self):
        """Test that Argon2 indices are deterministic with no salt."""

        first = make_blind_index("test", method=BlindIndexMethod.ARGON2, key=TEST_KEY)
        second = make_blind_index("test", method=BlindIndexMethod.ARGON2, key=TEST_KEY)

        assert first == second
        assert len(first) == 32

    def test_argon2_salted_differs_from_unsalted(self):
        """Test that an Argon2 salt changes the output."""

        unsalted = make_blind_index("test", method=BlindIndexMethod.ARGON2, key=TEST_KEY)
        salted = make_blind_index("test", method=BlindIndexMethod.ARGON2, salt=ORG_SALT, key=TEST_KEY)

        assert salted != unsalted
