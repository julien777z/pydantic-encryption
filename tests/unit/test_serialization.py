from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from enum import Enum
from traceback import format_exception
from uuid import UUID
from zoneinfo import ZoneInfo

import pytest

from pydantic_encryption.serialization import EncryptableValue, TypePrefix, decode_value, encode_value


class MixedText(str, Enum):
    """Text enum whose members print as their names."""

    MEMBER = "sample"


class MixedInteger(int, Enum):
    """Integer enum whose members print as their names."""

    MEMBER = 7


class MixedFloat(float, Enum):
    """Float enum whose members print as their names."""

    MEMBER = 1.5


class MixedDecimal(Decimal, Enum):
    """Decimal enum whose members print as their names."""

    MEMBER = "1.50"


class TestSerialization:
    """Test the ``version:type:data`` strings values encode to and decode from."""

    @pytest.mark.parametrize(
        ("value", "encoded"),
        [
            ("hello world", f"v1:{TypePrefix.STR}:hello world"),
            ("hello:world", f"v1:{TypePrefix.STR}:hello:world"),
            (
                b"\x00\x01\x02\x03binary\xff\xfe",
                f"v1:{TypePrefix.BYTES}:AAECA2JpbmFyef/+",
            ),
            (b"", f"v1:{TypePrefix.BYTES}:"),
            (42, f"v1:{TypePrefix.INT}:42"),
            (-123, f"v1:{TypePrefix.INT}:-123"),
            (True, f"v1:{TypePrefix.BOOL}:true"),
            (False, f"v1:{TypePrefix.BOOL}:false"),
            (date(2025, 1, 21), f"v1:{TypePrefix.DATE}:2025-01-21"),
            (datetime(2025, 1, 21, 14, 30, 45), f"v1:{TypePrefix.DATETIME}:2025-01-21T14:30:45"),
            (
                datetime(2025, 1, 21, 14, 30, 45, tzinfo=UTC),
                f"v1:{TypePrefix.DATETIME}:2025-01-21T14:30:45+00:00",
            ),
            (time(14, 30, 45), f"v1:{TypePrefix.TIME}:14:30:45"),
            (time(14, 30, 45, 123456), f"v1:{TypePrefix.TIME}:14:30:45.123456"),
            (time(14, 30, 45, tzinfo=UTC), f"v1:{TypePrefix.TIME}:14:30:45+00:00"),
            (timedelta(days=1, hours=2, minutes=30, seconds=45), f"v1:{TypePrefix.TIMEDELTA}:1,9045,0"),
            (timedelta(days=-1, hours=-2), f"v1:{TypePrefix.TIMEDELTA}:-2,79200,0"),
            (timedelta(seconds=1.5), f"v1:{TypePrefix.TIMEDELTA}:0,1,500000"),
            (3.14159, f"v1:{TypePrefix.FLOAT}:3.14159"),
            (-2.5, f"v1:{TypePrefix.FLOAT}:-2.5"),
            (1e-10, f"v1:{TypePrefix.FLOAT}:1e-10"),
            (Decimal("123.456789"), f"v1:{TypePrefix.DECIMAL}:123.456789"),
            (
                Decimal("0.123456789012345678901234567890"),
                f"v1:{TypePrefix.DECIMAL}:0.123456789012345678901234567890",
            ),
            (Decimal("-999.99"), f"v1:{TypePrefix.DECIMAL}:-999.99"),
            (
                UUID("12345678-1234-5678-1234-567812345678"),
                f"v1:{TypePrefix.UUID}:12345678-1234-5678-1234-567812345678",
            ),
        ],
        ids=[
            "str",
            "str-with-colon",
            "bytes",
            "bytes-empty",
            "int",
            "int-negative",
            "bool-true",
            "bool-false",
            "date",
            "datetime",
            "datetime-with-timezone",
            "time",
            "time-with-microseconds",
            "time-with-timezone",
            "timedelta",
            "timedelta-negative",
            "timedelta-fractional",
            "float",
            "float-negative",
            "float-scientific",
            "decimal",
            "decimal-high-precision",
            "decimal-negative",
            "uuid",
        ],
    )
    def test_value_encodes_and_decodes(self, value: EncryptableValue, encoded: str):
        """Test that a value encodes to its versioned string and decodes back to the same type."""

        decoded = decode_value(encoded)

        assert encode_value(value) == encoded
        assert decoded == value
        assert type(decoded) is type(value)

    @pytest.mark.parametrize(
        "value", [None, ["secret data"], {"secret": "data"}], ids=["none", "list", "dict"]
    )
    def test_unsupported_type_refused(self, value: object):
        """Test that encoding a value of a type no encrypted cell can hold raises with its type name."""

        with pytest.raises(TypeError, match=repr(type(value).__name__)):
            encode_value(value)

    @pytest.mark.parametrize(
        ("value", "plain"),
        [
            (MixedText.MEMBER, "sample"),
            (MixedInteger.MEMBER, 7),
            (MixedFloat.MEMBER, 1.5),
            (MixedDecimal.MEMBER, Decimal("1.50")),
        ],
        ids=["str", "int", "float", "decimal"],
    )
    def test_enum_member_encodes_as_its_value(self, value: EncryptableValue, plain: EncryptableValue):
        """Test that an enum member mixed with an encryptable type is stored as its value, not its name."""

        assert encode_value(value) == encode_value(plain)
        assert decode_value(encode_value(value)) == plain

    def test_time_without_fixed_offset_refused(self):
        """Test that a time whose zone needs a date to give an offset is refused rather than losing its zone."""

        with pytest.raises(ValueError, match="no fixed offset"):
            encode_value(time(9, tzinfo=ZoneInfo("Europe/Paris")))

    @pytest.mark.parametrize(
        "encoded",
        ["v99:str:secret data", "v2:str:hello world", "str:hello world", "no_colon_here", "", ":secret data"],
        ids=[
            "future-version",
            "next-version",
            "unversioned-type-prefix",
            "no-separator",
            "empty",
            "empty-version",
        ],
    )
    def test_unknown_version_refused(self, encoded: str):
        """Test that a version this build does not write raises rather than guessing."""

        with pytest.raises(RuntimeError, match="Unknown version"):
            decode_value(encoded)

    def test_unknown_version_hides_value(self):
        """Test that refusing a decrypted value without a version leaves the value out of the message."""

        with pytest.raises(RuntimeError) as refused:
            decode_value("secret data")

        assert "secret data" not in str(refused.value)

    def test_unknown_type_refused(self):
        """Test that a type prefix this build does not write raises."""

        with pytest.raises(RuntimeError, match="Unknown type"):
            decode_value("v1:mystery:secret data")

    @pytest.mark.parametrize(
        ("encoded", "error"),
        [
            ("v1:secret data", RuntimeError),
            *(
                (f"v1:{prefix}:secret data", ValueError)
                for prefix in (
                    TypePrefix.DATETIME,
                    TypePrefix.DATE,
                    TypePrefix.TIME,
                    TypePrefix.TIMEDELTA,
                    TypePrefix.INT,
                    TypePrefix.FLOAT,
                )
            ),
        ],
        ids=["untyped", "datetime", "date", "time", "timedelta", "int", "float"],
    )
    def test_undecodable_value_hidden(self, encoded: str, error: type[Exception]):
        """Test that refusing a decrypted value leaves the value out of the printed traceback."""

        with pytest.raises(error) as refused:
            decode_value(encoded)

        assert "secret data" not in "".join(format_exception(refused.value))
