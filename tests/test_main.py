"""
Tests for the password analyzer and generator.

Run with:
    python -m unittest discover tests
"""

import argparse
import io
import json
import math
import unittest

from contextlib import redirect_stdout

from main import run_check, run_generate
from src.analyzer import (
    analyze_password,
    estimate_crack_time_seconds,
    format_crack_time,
    _detect_pool_size,
    _calculate_entropy,
)
from src.generator import generate_password


class TestDetectPoolSize(unittest.TestCase):

    def test_lowercase_only(self):
        self.assertEqual(_detect_pool_size("abcdef"), 26)

    def test_lowercase_and_uppercase(self):
        self.assertEqual(_detect_pool_size("abcDEF"), 52)

    def test_all_four_classes(self):
        self.assertEqual(_detect_pool_size("aB3!"), 26 + 26 + 10 + 32)

    def test_unicode_letters_count_as_letters_not_symbols(self):
        self.assertEqual(_detect_pool_size("äöü"), 26)
        self.assertEqual(_detect_pool_size("Äö9!"), 26 + 26 + 10 + 32)

    def test_empty_string_has_zero_pool(self):
        self.assertEqual(_detect_pool_size(""), 0)


class TestCalculateEntropy(unittest.TestCase):

    def test_longer_password_has_higher_entropy(self):
        short_entropy = _calculate_entropy("abc", 26)
        long_entropy = _calculate_entropy("abcdefgh", 26)
        self.assertGreater(long_entropy, short_entropy)

    def test_larger_pool_has_higher_entropy_at_same_length(self):
        small_pool_entropy = _calculate_entropy("abcdefgh", 26)
        large_pool_entropy = _calculate_entropy("abcdefgh", 94)
        self.assertGreater(large_pool_entropy, small_pool_entropy)

    def test_empty_password_has_zero_entropy(self):
        self.assertEqual(_calculate_entropy("", 26), 0.0)


class TestAnalyzePassword(unittest.TestCase):

    def test_common_password_is_flagged(self):
        result = analyze_password("password")
        self.assertTrue(result.is_common_password)
        self.assertEqual(result.strength_label, "Very Weak")

    def test_newly_added_common_passwords_are_flagged(self):
        for common in ("qwertyuiop", "admin1234", "welcome1", "monkey123",
                       "dragon123", "shadow123", "letmein123"):
            result = analyze_password(common)
            self.assertTrue(result.is_common_password, common)
            self.assertEqual(result.strength_label, "Very Weak")

    def test_leetspeak_variants_of_common_passwords_are_flagged(self):
        for variant in ("p@ssw0rd", "P@55w0rd", "l3tme1n", "adm1n"):
            result = analyze_password(variant)
            self.assertTrue(result.is_common_password, variant)
            self.assertEqual(result.strength_label, "Very Weak")

    def test_leetspeak_reason_names_the_variant(self):
        result = analyze_password("p@ssw0rd")
        self.assertTrue(any("leetspeak variant" in r for r in result.reasons))
        self.assertEqual(result.crack_time_seconds, 0.0)

    def test_common_password_with_appended_suffix_is_flagged(self):
        for variant in ("Password123!", "dragon99", "p@ssw0rd2024", "letmein!"):
            result = analyze_password(variant)
            self.assertTrue(result.is_common_password, variant)
            self.assertEqual(result.strength_label, "Very Weak")
            self.assertEqual(result.crack_time_seconds, 0.0)

    def test_uncommon_password_with_suffix_is_not_flagged(self):
        result = analyze_password("Tr7!kQ9#mZ2&wP99")
        self.assertFalse(result.is_common_password)

    def test_uncommon_leetspeak_password_is_not_flagged(self):
        result = analyze_password("5tr0ng!Pass")
        self.assertFalse(result.is_common_password)

    def test_long_passphrase_scores_well_despite_no_symbols(self):
        # This is the key entropy-over-naive-rules demonstration:
        # a long, all-lowercase passphrase should still score strong.
        result = analyze_password("correcthorsebatterystaple")
        self.assertIn(result.strength_label, ["Strong", "Very Strong"])

    def test_short_password_is_weak(self):
        result = analyze_password("abc")
        self.assertEqual(result.strength_label, "Very Weak")

    def test_empty_password_is_very_weak_with_zero_entropy(self):
        result = analyze_password("")
        self.assertEqual(result.strength_label, "Very Weak")
        self.assertEqual(result.entropy_bits, 0.0)
        self.assertEqual(result.pool_size, 0)
        self.assertEqual(result.crack_time_seconds, 0.0)
        self.assertEqual(result.crack_time_display, "less than a second")
        self.assertGreater(len(result.reasons), 0)

    def test_complex_short_password_beats_naive_expectations_correctly(self):
        # A short password with all character classes still shouldn't
        # be rated as strong as a long one — length dominates entropy.
        short_complex = analyze_password("Xy9!")
        long_simple = analyze_password("aaaaaaaaaaaaaaaa")
        self.assertGreater(long_simple.entropy_bits, short_complex.entropy_bits)

    def test_unicode_password_gets_no_false_missing_class_reasons(self):
        result = analyze_password("pässwördÄ9!")
        self.assertFalse(any("No lowercase" in r for r in result.reasons))
        self.assertFalse(any("No uppercase" in r for r in result.reasons))
        self.assertFalse(any("No symbols" in r for r in result.reasons))

    def test_reasons_list_is_never_empty(self):
        result = analyze_password("Str0ng!Pass#word99")
        self.assertGreater(len(result.reasons), 0)


class TestGeneratePassword(unittest.TestCase):

    def test_generated_password_has_requested_length(self):
        password = generate_password(length=20)
        self.assertEqual(len(password), 20)

    def test_generated_password_contains_all_required_classes(self):
        password = generate_password(length=16)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))

    def test_no_symbols_flag_excludes_symbols(self):
        password = generate_password(length=16, use_symbols=False)
        self.assertTrue(all(c.isalnum() for c in password))

    def test_too_short_length_raises_error(self):
        with self.assertRaises(ValueError):
            generate_password(length=4)

    def test_minimum_length_of_eight_is_accepted(self):
        password = generate_password(length=8)
        self.assertEqual(len(password), 8)

    def test_length_seven_is_rejected(self):
        with self.assertRaises(ValueError):
            generate_password(length=7)

    def test_absurd_length_is_rejected_instead_of_hanging(self):
        with self.assertRaises(ValueError):
            generate_password(length=100000)

    def test_exclude_ambiguous_leaves_out_confusing_characters(self):
        for _ in range(20):
            password = generate_password(length=16, exclude_ambiguous=True)
            self.assertTrue(all(c not in "Il1O0" for c in password))

    def test_exclude_ambiguous_still_contains_all_required_classes(self):
        password = generate_password(length=16, exclude_ambiguous=True)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))

    def test_generated_passwords_are_not_identical(self):
        # Sanity check that generation is actually randomized, not
        # accidentally deterministic.
        pw1 = generate_password(length=16)
        pw2 = generate_password(length=16)
        self.assertNotEqual(pw1, pw2)


class TestCheckCommand(unittest.TestCase):

    def _run_check(self, password, as_json=False):
        args = argparse.Namespace(password=password, json=as_json,
                                  fail_under=None)
        output = io.StringIO()
        with redirect_stdout(output):
            run_check(args)
        return output.getvalue()

    def test_check_prints_the_strength_report(self):
        output = self._run_check("correcthorsebatterystaple")
        self.assertIn("Strength: Very Strong", output)
        self.assertIn("Estimated entropy:", output)

    def test_check_json_output_is_parseable_and_complete(self):
        output = self._run_check("correcthorsebatterystaple", as_json=True)
        data = json.loads(output)
        self.assertEqual(data["strength_label"], "Very Strong")
        self.assertEqual(data["pool_size"], 26)
        self.assertFalse(data["is_common_password"])
        self.assertGreater(len(data["reasons"]), 0)

    def test_check_json_reports_infinite_crack_time_as_null(self):
        # A raw Infinity would make the output invalid JSON, so a
        # very long password must come out as null instead.
        output = self._run_check("Aa1!" * 50, as_json=True)
        data = json.loads(output)
        self.assertIsNone(data["crack_time_seconds"])
        self.assertEqual(data["crack_time_display"], "over a trillion years")

    def test_check_json_flags_a_common_password(self):
        output = self._run_check("password", as_json=True)
        data = json.loads(output)
        self.assertTrue(data["is_common_password"])
        self.assertEqual(data["crack_time_seconds"], 0.0)


    def test_fail_under_exits_nonzero_for_a_weak_password(self):
        args = argparse.Namespace(password="abc", json=False, fail_under=60)
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                run_check(args)
        self.assertEqual(caught.exception.code, 1)

    def test_fail_under_passes_for_a_strong_password(self):
        args = argparse.Namespace(
            password="correcthorsebatterystaple", json=True, fail_under=60
        )
        output = io.StringIO()
        with redirect_stdout(output):
            run_check(args)
        self.assertEqual(json.loads(output.getvalue())["strength_label"],
                         "Very Strong")

    def test_fail_under_rejects_a_negative_threshold(self):
        args = argparse.Namespace(password="abc", json=False, fail_under=-1)
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                run_check(args)
        self.assertEqual(caught.exception.code, 2)


class TestGenerateCommand(unittest.TestCase):

    def _run_generate(self, **kwargs):
        args = argparse.Namespace(
            length=kwargs.get("length", 16),
            no_symbols=kwargs.get("no_symbols", False),
            exclude_ambiguous=kwargs.get("exclude_ambiguous", False),
            count=kwargs.get("count", 1),
            json=kwargs.get("json", False),
        )
        output = io.StringIO()
        with redirect_stdout(output):
            run_generate(args)
        return output.getvalue()

    def test_count_one_prints_one_password(self):
        output = self._run_generate(count=1)
        self.assertEqual(output.count("Generated password:"), 1)

    def test_count_three_prints_three_passwords(self):
        output = self._run_generate(count=3)
        self.assertEqual(output.count("Generated password:"), 3)

    def test_generate_json_output_is_parseable(self):
        output = self._run_generate(count=3, json=True)
        data = json.loads(output)
        self.assertEqual(len(data), 3)
        for entry in data:
            self.assertEqual(len(entry["password"]), 16)
            self.assertIn("strength_label", entry)
            self.assertGreater(entry["entropy_bits"], 0)

    def test_count_over_the_cap_exits_with_error(self):
        args = argparse.Namespace(
            length=16, no_symbols=False, exclude_ambiguous=False,
            count=1001, json=False,
        )
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                run_generate(args)

    def test_count_zero_exits_with_error(self):
        args = argparse.Namespace(
            length=16, no_symbols=False, exclude_ambiguous=False, count=0,
            json=False,
        )
        with self.assertRaises(SystemExit):
            run_generate(args)


class TestCrackTime(unittest.TestCase):

    def test_zero_entropy_cracks_instantly(self):
        self.assertEqual(estimate_crack_time_seconds(0), 0.0)

    def test_higher_entropy_takes_longer_to_crack(self):
        weak = estimate_crack_time_seconds(30)
        strong = estimate_crack_time_seconds(70)
        self.assertGreater(strong, weak)

    def test_format_subsecond(self):
        self.assertEqual(format_crack_time(0.4), "less than a second")

    def test_format_seconds_and_minutes(self):
        self.assertEqual(format_crack_time(45), "45 seconds")
        self.assertEqual(format_crack_time(600), "10 minutes")

    def test_format_uses_singular_units_for_one(self):
        self.assertEqual(format_crack_time(1), "1 second")
        self.assertEqual(format_crack_time(60), "1 minute")
        self.assertEqual(format_crack_time(3600), "1 hour")
        self.assertEqual(format_crack_time(86400), "1 day")
        self.assertEqual(format_crack_time(31_536_000), "1 year")

    def test_format_hours_and_days(self):
        self.assertEqual(format_crack_time(7200), "2 hours")
        self.assertEqual(format_crack_time(432000), "5 days")

    def test_format_promotes_rounded_values_to_the_next_unit(self):
        # Regression test: 3599 seconds is 59.98 minutes, and the
        # old rounding printed "60 minutes" instead of "1 hour".
        # The same off-by-one-unit happened at every boundary.
        self.assertEqual(format_crack_time(3599), "1 hour")
        self.assertEqual(format_crack_time(86399), "1 day")
        self.assertEqual(format_crack_time(31_535_999), "1 year")
        self.assertEqual(
            format_crack_time(31_536_000 * 999.6), "1.0 thousand years"
        )

    def test_format_years_and_beyond(self):
        self.assertEqual(format_crack_time(31_536_000 * 120), "120 years")
        self.assertIn("thousand years", format_crack_time(31_536_000 * 4500))
        self.assertEqual(
            format_crack_time(31_536_000 * 2_000_000_000_000),
            "over a trillion years",
        )

    def test_analysis_reports_crack_time(self):
        result = analyze_password("correcthorsebatterystaple")
        self.assertGreater(result.crack_time_seconds, 0)
        self.assertEqual(result.crack_time_display, "over a trillion years")

    def test_common_password_crack_time_is_instant(self):
        result = analyze_password("password")
        self.assertEqual(result.crack_time_seconds, 0.0)
        self.assertTrue(result.crack_time_display.startswith("instantly"))

    def test_huge_entropy_returns_infinite_crack_time(self):
        # Regression test: past roughly 1024 bits of entropy the raw
        # 2 ** entropy calculation overflows a float and raises
        # OverflowError instead of returning a number.
        self.assertEqual(estimate_crack_time_seconds(2000), math.inf)
        self.assertEqual(format_crack_time(math.inf), "over a trillion years")

    def test_very_long_password_does_not_crash(self):
        result = analyze_password("Aa1!" * 50)  # 200 characters
        # The repeated block caps the label, but the crack time
        # estimate must still not overflow.
        self.assertEqual(result.strength_label, "Weak")
        self.assertEqual(result.crack_time_seconds, math.inf)
        self.assertEqual(result.crack_time_display, "over a trillion years")


class TestPatternDetection(unittest.TestCase):

    def test_repeated_characters_are_flagged(self):
        result = analyze_password("Mypaaassword1!")
        self.assertTrue(any("in a row" in r for r in result.reasons))

    def test_repeated_run_reports_its_full_length(self):
        # Regression test: the old scan stopped counting at 3, so a
        # five character run was reported as only three repeats.
        result = analyze_password("Mypaaaaassword1!")
        self.assertTrue(any("5 times in a row" in r for r in result.reasons))

    def test_two_repeats_are_not_flagged(self):
        result = analyze_password("Moonlight7!Trail")
        self.assertFalse(any("in a row" in r for r in result.reasons))

    def test_letter_sequence_is_flagged(self):
        result = analyze_password("myabcPass9!word")
        self.assertTrue(any("sequence" in r for r in result.reasons))

    def test_descending_and_digit_sequences_are_flagged(self):
        self.assertTrue(any(
            "sequence" in r for r in analyze_password("Zyx9!strongpass").reasons
        ))
        self.assertTrue(any(
            "sequence" in r for r in analyze_password("pass321Word!x").reasons
        ))

    def test_clean_password_has_no_pattern_reasons(self):
        result = analyze_password("Tr7!kQ9#mZ2&wP")
        self.assertFalse(any("sequence" in r for r in result.reasons))
        self.assertFalse(any("in a row" in r for r in result.reasons))

    def test_keyboard_row_walk_is_flagged(self):
        result = analyze_password("Qwerty99!x")
        self.assertTrue(any("sequence" in r for r in result.reasons))

    def test_keyboard_diagonal_walk_is_flagged(self):
        result = analyze_password("1qazXsw2!pl")
        self.assertTrue(any("sequence" in r for r in result.reasons))

    def test_home_row_walk_is_flagged(self):
        result = analyze_password("Asdf1234!zx")
        self.assertTrue(any("sequence" in r for r in result.reasons))

    def test_repeated_run_lowers_the_strength_label(self):
        # Regression test: detection used to warn in reasons only, so
        # this 12 character single letter password scored 56.4 bits
        # and was labelled "Moderate" despite the repeated run.
        result = analyze_password("aaaaaaaaaaaa")
        self.assertGreaterEqual(result.entropy_bits, 36)
        self.assertEqual(result.strength_label, "Weak")

    def test_sequence_lowers_the_strength_label(self):
        # Same regression for sequences: 56.4 bits on paper, but the
        # "abc" sequence means guessing tools try it early.
        result = analyze_password("abcdefghijkl")
        self.assertGreaterEqual(result.entropy_bits, 36)
        self.assertEqual(result.strength_label, "Weak")

    def test_pattern_caps_an_otherwise_very_strong_password(self):
        result = analyze_password("Mypaaassword1!")
        self.assertGreaterEqual(result.entropy_bits, 80)
        self.assertEqual(result.strength_label, "Weak")

    def test_password_without_a_pattern_keeps_its_entropy_label(self):
        result = analyze_password("correcthorsebatterystaple")
        self.assertEqual(result.strength_label, "Very Strong")

    def test_repeated_block_is_flagged(self):
        result = analyze_password("Xyz9Xyz9Xyz9!q")
        self.assertTrue(any("block 'xyz9'" in r for r in result.reasons))

    def test_repeated_block_lowers_the_strength_label(self):
        result = analyze_password("Kx9!Kx9!Kx9!Kx9!")
        self.assertGreaterEqual(result.entropy_bits, 80)
        self.assertEqual(result.strength_label, "Weak")

    def test_two_character_block_needs_three_repeats(self):
        result = analyze_password("Qwxyxy9!mZ2&")
        self.assertFalse(any("block" in r for r in result.reasons))
        result = analyze_password("Qwxyxyxy9!mZ")
        self.assertTrue(any("block 'xy'" in r for r in result.reasons))

    def test_calendar_year_is_flagged(self):
        result = analyze_password("Summer2024!x")
        self.assertTrue(any("year 2024" in r for r in result.reasons))

    def test_year_lowers_the_strength_label(self):
        # 78.7 bits on paper, but a memorable year is one of the
        # first things guessing tools try, so the label is capped.
        result = analyze_password("Summer2024!x")
        self.assertGreaterEqual(result.entropy_bits, 60)
        self.assertEqual(result.strength_label, "Weak")

    def test_year_outside_1900_to_2099_is_not_flagged(self):
        result = analyze_password("Summer1899!x")
        self.assertFalse(any("year" in r for r in result.reasons))


if __name__ == "__main__":
    unittest.main()


class TestDatePattern(unittest.TestCase):

    def test_separated_dates_are_flagged(self):
        for pw in ("Xk9!1998-05-12", "Xk9!12/05/1998", "Xk9!12.05.1998".replace(".", "/")):
            result = analyze_password(pw)
            self.assertTrue(any("date" in r for r in result.reasons), pw)
            self.assertEqual(result.strength_label, "Weak", pw)

    def test_compact_dates_are_flagged(self):
        for pw in ("Xk9!19980512zz", "Xk9!12051998zz"):
            result = analyze_password(pw)
            self.assertTrue(any("date" in r for r in result.reasons), pw)

    def test_invalid_month_is_not_a_date(self):
        result = analyze_password("Xk9!19981340zz")
        self.assertFalse(any("date" in r for r in result.reasons))

    def test_bare_year_still_reported_once(self):
        result = analyze_password("Xk9!born1998zz")
        self.assertTrue(any("year 1998" in r for r in result.reasons))
        self.assertFalse(any("date" in r for r in result.reasons))


class TestReversedCommonPassword(unittest.TestCase):

    def test_reversed_common_passwords_are_flagged(self):
        for pw in ("drowssap", "Drowssap", "eknom".replace("eknom", "yeknom"), "niemtel"):
            result = analyze_password(pw)
            self.assertTrue(result.is_common_password, pw)
            self.assertEqual(result.strength_label, "Very Weak", pw)

    def test_reversed_leetspeak_is_flagged(self):
        result = analyze_password("dr0wss@p")
        self.assertTrue(result.is_common_password)

    def test_ordinary_password_is_not_flagged_as_reversed(self):
        result = analyze_password("Xk9!mQ2#vL8p")
        self.assertFalse(result.is_common_password)


class TestExcludeCharacters(unittest.TestCase):

    def test_excluded_characters_never_appear(self):
        for _ in range(50):
            pw = generate_password(24, exclude_characters="aA1!xyzXYZ789")
            self.assertFalse(set(pw) & set("aA1!xyzXYZ789"), pw)

    def test_excluding_a_whole_class_raises(self):
        import string as _string
        with self.assertRaises(ValueError):
            generate_password(16, exclude_characters=_string.digits)

    def test_excluding_all_symbols_raises_only_with_symbols(self):
        import string as _string
        with self.assertRaises(ValueError):
            generate_password(16, exclude_characters=_string.punctuation)
        pw = generate_password(16, use_symbols=False,
                               exclude_characters=_string.punctuation)
        self.assertEqual(len(pw), 16)

    def test_cli_exclude_flag(self):
        args = argparse.Namespace(length=20, no_symbols=False, count=1,
                                  json=True, exclude_ambiguous=False,
                                  exclude="abcABC123", passphrase=False,
                                  words=6, separator="-")
        out = io.StringIO()
        with redirect_stdout(out):
            run_generate(args)
        pw = json.loads(out.getvalue())[0]["password"]
        self.assertFalse(set(pw) & set("abcABC123"), pw)


class TestPassphrase(unittest.TestCase):

    def test_word_list_has_64_unique_words(self):
        from src.generator import PASSPHRASE_WORDS
        self.assertEqual(len(PASSPHRASE_WORDS), 64)
        self.assertEqual(len(set(PASSPHRASE_WORDS)), 64)

    def test_passphrase_shape(self):
        from src.generator import PASSPHRASE_WORDS, generate_passphrase
        phrase = generate_passphrase(5)
        words = phrase.split("-")
        self.assertEqual(len(words), 5)
        self.assertTrue(all(w in PASSPHRASE_WORDS for w in words))

    def test_custom_separator(self):
        from src.generator import generate_passphrase
        self.assertEqual(len(generate_passphrase(4, separator=".").split(".")), 4)

    def test_word_count_bounds(self):
        from src.generator import generate_passphrase
        with self.assertRaises(ValueError):
            generate_passphrase(2)
        with self.assertRaises(ValueError):
            generate_passphrase(33)

    def test_cli_passphrase_flag(self):
        args = argparse.Namespace(length=16, no_symbols=False, count=1,
                                  json=True, exclude_ambiguous=False,
                                  exclude="", passphrase=True, words=4,
                                  separator="-")
        out = io.StringIO()
        with redirect_stdout(out):
            run_generate(args)
        pw = json.loads(out.getvalue())[0]["password"]
        self.assertEqual(len(pw.split("-")), 4)


class TestBatchCheck(unittest.TestCase):

    def _run(self, text, **overrides):
        import tempfile, os
        from main import run_batch
        args = argparse.Namespace(file=None, json=False, fail_under=None)
        for key, value in overrides.items():
            setattr(args, key, value)
        if args.file is None:
            handle, path = tempfile.mkstemp()
            with os.fdopen(handle, "w") as fh:
                fh.write(text)
            args.file = path
            self.addCleanup(os.unlink, path)
        out = io.StringIO()
        code = 0
        try:
            with redirect_stdout(out):
                run_batch(args)
        except SystemExit as e:
            code = e.code
        return code, out.getvalue()

    def test_batch_reports_labels_without_echoing_passwords(self):
        code, out = self._run("password\nXk9!mQ2#vL8pZ4\n")
        self.assertEqual(code, 0)
        self.assertIn("line 1: Very Weak", out)
        self.assertIn("Checked 2 passwords", out)
        self.assertNotIn("Xk9!mQ2#vL8pZ4", out)

    def test_batch_skips_blank_lines_but_keeps_line_numbers(self):
        code, out = self._run("\n\nXk9!mQ2#vL8pZ4\n")
        self.assertIn("line 3:", out)

    def test_batch_fail_under_exits_one(self):
        code, _ = self._run("password\n", fail_under=60)
        self.assertEqual(code, 1)

    def test_batch_json_shape(self):
        code, out = self._run("password\n", json=True)
        rows = json.loads(out)
        self.assertEqual(rows[0]["line"], 1)
        self.assertTrue(rows[0]["is_common_password"])
        self.assertNotIn("password", rows[0])

    def test_batch_empty_input_exits_two(self):
        code, _ = self._run("\n\n")
        self.assertEqual(code, 2)


class TestSuggestions(unittest.TestCase):

    def test_short_common_password_gets_suggestions(self):
        result = analyze_password("password")
        self.assertTrue(any("passphrase" in s for s in result.suggestions))
        self.assertTrue(any("12 characters" in s for s in result.suggestions))

    def test_date_password_suggests_dropping_the_date(self):
        result = analyze_password("Xk9!1998-05-12zz")
        self.assertTrue(any("Drop the date" in s for s in result.suggestions))

    def test_strong_password_needs_no_suggestions(self):
        result = analyze_password("Xk9!mQ2#vL8pZ4wR7")
        self.assertEqual(result.suggestions, [])

    def test_check_json_includes_suggestions(self):
        args = argparse.Namespace(password="password", json=True,
                                  fail_under=None)
        out = io.StringIO()
        with redirect_stdout(out):
            run_check(args)
        self.assertIn("suggestions", json.loads(out.getvalue()))
