import pytest

from pydantic_encryption import is_encrypted
from pydantic_encryption.types import (
    BlindIndexValue,
    EncryptedValue,
    EncryptedValueAccessError,
    HashedValue,
    TaggedBytes,
)


class TestTaggedBytes:
    """Test the bytes types marking encrypted, hashed and blind-indexed values."""

    @pytest.mark.parametrize("value_type", [EncryptedValue, HashedValue, BlindIndexValue])
    @pytest.mark.parametrize("raw", ["sample", b"sample"], ids=["text", "bytes"])
    def test_value_holds_bytes(self, value_type: type[TaggedBytes], raw: str | bytes):
        """Test that a value made from text or bytes is of its own type and equals the bytes it holds."""

        value = value_type(raw)

        assert type(value) is value_type
        assert value == b"sample"
        assert bytes(value) == b"sample"
        assert hash(value) == hash(b"sample")

    @pytest.mark.parametrize("value_type", [EncryptedValue, HashedValue, BlindIndexValue])
    def test_repr_is_safe_marker(self, value_type: type[TaggedBytes]):
        """Test that a value's repr names its type and length rather than the bytes it holds."""

        assert repr(value_type(b"sample")) == f"<{value_type.__name__}: 6 bytes>"

    @pytest.mark.parametrize(
        "render", [str, "{}".format, lambda value: "%s" % value], ids=["str", "format", "percent"]
    )
    def test_encrypted_value_refuses_text(self, render: type[str]):
        """Test that rendering a ciphertext as text raises, naming how to decrypt or read its bytes."""

        with pytest.raises(EncryptedValueAccessError, match=r"decrypt_pending_fields[\s\S]*bytes\(value\)"):
            render(EncryptedValue(b"sample"))

    @pytest.mark.parametrize("value_type", [HashedValue, BlindIndexValue])
    def test_digest_renders_as_bytes(self, value_type: type[TaggedBytes]):
        """Test that a hash or blind index renders as text the way plain bytes do."""

        assert str(value_type(b"sample")) == str(b"sample")

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (EncryptedValue(b"sample"), True),
            (b"sample", False),
            ("sample", False),
            (None, False),
            (HashedValue(b"sample"), False),
            (BlindIndexValue(b"sample"), False),
        ],
        ids=["encrypted", "bytes", "text", "none", "hashed", "blind-index"],
    )
    def test_only_ciphertext_reported_encrypted(self, value: object, expected: bool):
        """Test that only a ciphertext is reported as encrypted."""

        assert is_encrypted(value) is expected
