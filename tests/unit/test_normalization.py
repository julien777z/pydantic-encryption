import pytest

from pydantic_encryption.normalization import normalize_value


class TestStripWhitespace:
    """Test collapsing and stripping whitespace."""

    def test_strips_leading_trailing(self):
        """Test that leading and trailing whitespace is removed."""

        assert normalize_value("  hello  ", {"strip_whitespace": True}) == "hello"

    def test_collapses_internal_whitespace(self):
        """Test that an interior run becomes one space."""

        assert normalize_value("hello   world", {"strip_whitespace": True}) == "hello world"

    def test_strips_and_collapses(self):
        """Test that stripping and collapsing happen together."""

        assert normalize_value("  hello   world  ", {"strip_whitespace": True}) == "hello world"

    def test_tabs_and_newlines(self):
        """Test that tabs and newlines count as whitespace."""

        assert normalize_value("\thello\n\tworld\n", {"strip_whitespace": True}) == "hello world"

    def test_noop_when_disabled(self):
        """Test that whitespace stays when the flag is unset."""

        assert normalize_value("  hello   world  ", {}) == "  hello   world  "


class TestStripNonCharacters:
    """Test removing everything but letters."""

    def test_removes_digits_and_symbols(self):
        """Test that digits and symbols are removed."""

        assert normalize_value("hello123world!", {"strip_non_characters": True}) == "helloworld"

    def test_keeps_only_letters(self):
        """Test that a value without letters becomes empty."""

        assert normalize_value("12 (34) 56-78", {"strip_non_characters": True}) == ""

    def test_preserves_mixed_case(self):
        """Test that letters keep their case."""

        assert normalize_value("Hello World 123", {"strip_non_characters": True}) == "HelloWorld"


class TestStripNonDigits:
    """Test removing everything but digits."""

    def test_removes_non_digits(self):
        """Test that letters and symbols are removed."""

        assert normalize_value("a1 (b2) c3-d4", {"strip_non_digits": True}) == "1234"

    def test_keeps_only_digits(self):
        """Test that digits on both sides of letters join."""

        assert normalize_value("abc123def456", {"strip_non_digits": True}) == "123456"

    def test_empty_when_no_digits(self):
        """Test that a value without digits becomes empty."""

        assert normalize_value("hello world", {"strip_non_digits": True}) == ""


class TestStripTrailingPunctuation:
    """Test stripping trailing periods and commas from whitespace-separated tokens."""

    def test_removes_trailing_period(self):
        """Test that a period ending the last token is removed."""

        assert normalize_value("first second.", {"strip_trailing_punctuation": True}) == "first second"

    def test_removes_trailing_comma(self):
        """Test that a comma ending an interior token is removed."""

        assert normalize_value("first, second", {"strip_trailing_punctuation": True}) == "first second"

    def test_removes_trailing_run(self):
        """Test that a whole run of trailing punctuation is removed at once."""

        assert normalize_value("first.., second.,", {"strip_trailing_punctuation": True}) == "first second"

    def test_drops_punctuation_only_tokens(self):
        """Test that a token left empty vanishes together with its leading separator."""

        assert normalize_value("first , second", {"strip_trailing_punctuation": True}) == "first second"

    def test_drops_leading_punctuation_token(self):
        """Test that a leading token vanishes alone, having no leading separator to take."""

        assert normalize_value(". first", {"strip_trailing_punctuation": True}) == " first"

    def test_padded_leading_token_drops_the_same(self):
        """Test that incidental whitespace before a leading token cannot change the result."""

        padded = normalize_value(" . first", {"strip_trailing_punctuation": True})

        assert padded == normalize_value(". first", {"strip_trailing_punctuation": True})

    def test_dropped_token_takes_only_leading_separator(self):
        """Test that the whitespace run after a dropped token survives untouched."""

        assert normalize_value("first ,  second", {"strip_trailing_punctuation": True}) == "first  second"

    def test_long_interior_run_returns_quickly(self):
        """Test that a huge punctuation run inside a token passes through unchanged."""

        value = "a " + "." * 200_000 + "b"

        assert normalize_value(value, {"strip_trailing_punctuation": True}) == value

    def test_keeps_interior_punctuation(self):
        """Test that punctuation inside a token is untouched."""

        assert normalize_value("a.b. c", {"strip_trailing_punctuation": True}) == "a.b c"

    def test_whitespace_is_preserved(self):
        """Test that whitespace around surviving tokens is left alone."""

        assert normalize_value("  a.   b. ", {"strip_trailing_punctuation": True}) == "  a   b "

    def test_empty_string_stays_empty(self):
        """Test that an empty input passes through unchanged."""

        assert normalize_value("", {"strip_trailing_punctuation": True}) == ""

    def test_noop_when_disabled(self):
        """Test that the flag left unset changes nothing."""

        assert normalize_value("first second.", {}) == "first second."


class TestNormalizeToLowercase:
    """Test lowercasing."""

    def test_lowercases(self):
        """Test that letters become lowercase and other characters stay."""

        assert normalize_value("AbC-123", {"normalize_to_lowercase": True}) == "abc-123"

    def test_already_lowercase(self):
        """Test that lowercase text is unchanged."""

        assert normalize_value("hello", {"normalize_to_lowercase": True}) == "hello"


class TestNormalizeToUppercase:
    """Test uppercasing."""

    def test_uppercases(self):
        """Test that letters become uppercase and other characters stay."""

        assert normalize_value("AbC-123", {"normalize_to_uppercase": True}) == "ABC-123"


class TestCombined:
    """Test flags applied together."""

    def test_whitespace_then_lowercase(self):
        """Test that whitespace and case normalize together."""

        assert (
            normalize_value("  Hello  World  ", {"strip_whitespace": True, "normalize_to_lowercase": True})
            == "hello world"
        )

    def test_strip_non_digits_then_no_case_effect(self):
        """Test that a case flag leaves digits as they are."""

        result = normalize_value(
            "Label: a1-b2-c3", {"strip_non_digits": True, "normalize_to_lowercase": True}
        )
        assert result == "123"

    def test_whitespace_collapsed_before_trailing_punctuation(self):
        """Test that whitespace collapses first, leaving the run after a dropped token as it stands."""

        assert (
            normalize_value("a ,  b", {"strip_whitespace": True, "strip_trailing_punctuation": True}) == "a b"
        )

    def test_bytes_normalized_as_text(self):
        """Test that UTF-8 bytes are normalized as the text they encode and stay bytes."""

        assert normalize_value(" É ".encode(), {"strip_whitespace": True}) == "É".encode()

    def test_unflagged_bytes_returned_unchanged(self):
        """Test that bytes that are not text pass through when no flag is set."""

        assert normalize_value(b"\xff", {"strip_whitespace": False}) == b"\xff"

    def test_all_strip_options(self):
        """Test that whitespace and non-letters are removed together."""

        result = normalize_value(
            "  Hello 123 World!  ",
            {"strip_whitespace": True, "strip_non_characters": True},
        )
        assert result == "HelloWorld"


class TestConflictingOptions:
    """Test flag combinations that contradict each other."""

    def test_strip_non_characters_and_strip_non_digits_raises(self):
        """Test that keeping only letters and only digits is refused."""

        with pytest.raises(ValueError, match="strip_non_characters and strip_non_digits cannot both be True"):
            normalize_value("test", {"strip_non_characters": True, "strip_non_digits": True})

    def test_normalize_to_lowercase_and_normalize_to_uppercase_raises(self):
        """Test that lowercasing and uppercasing is refused."""

        with pytest.raises(
            ValueError, match="normalize_to_lowercase and normalize_to_uppercase cannot both be True"
        ):
            normalize_value("test", {"normalize_to_lowercase": True, "normalize_to_uppercase": True})
