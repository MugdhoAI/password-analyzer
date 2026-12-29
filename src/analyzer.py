"""
analyzer.py

Scores password strength using entropy math instead of naive rule
counting ("has a number? +1 point"). No CLI or generation logic here —
this module only analyzes a given password string and returns
structured results, same decide/act separation as the earlier
projects' classifier.py and wifi_string.py.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field


# Character pool sizes used to estimate entropy. These represent how
# many distinct characters an attacker must guess from, per position,
# once they know which character classes are present.
POOL_LOWERCASE = 26
POOL_UPPERCASE = 26
POOL_DIGITS = 10
POOL_SYMBOLS = 32  # common punctuation/symbol set on a standard keyboard

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "letmein",
    "monkey", "111111", "iloveyou", "admin", "welcome", "password1",
    "123456789", "12345", "1234567", "123123", "1234", "qwerty123",
    "football", "baseball", "sunshine", "master", "killer", "shadow",
    "superman", "trustno1", "starwars", "charlie", "pokemon", "naruto",
    "dragon", "princess", "computer", "michelle", "jessica", "pepper",
    "1234567890", "000000", "654321", "admin123", "login", "passw0rd",
    "qwertyuiop", "12345678910", "admin1234", "letmein123", "welcome1",
    "monkey123", "dragon123", "football1", "sunshine1", "iloveyou1",
    "princess1", "shadow123",
}

# Leetspeak substitutions: a common password typed with these swaps
# ("p@ssw0rd", "l3tme1n") is in every cracking dictionary's rule set,
# so the common password check undoes them before comparing.
_LEET_TRANSLATION = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "!": "i",
})


def _normalize_leetspeak(password: str) -> str:
    """Return the password lowercased with leetspeak swaps undone."""
    return password.lower().translate(_LEET_TRANSLATION)

# Assumed guessing rate for an offline attack against a fast hash
# (for example MD5 or SHA-1) on modern GPU hardware. Online attacks
# against a rate limited login form are far slower; this number is
# deliberately the pessimistic case.
OFFLINE_GUESSES_PER_SECOND = 10_000_000_000


@dataclass
class AnalysisResult:
    """Structured result of analyzing a password's strength."""
    entropy_bits: float
    pool_size: int
    strength_label: str
    reasons: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    is_common_password: bool = False
    crack_time_seconds: float = 0.0
    crack_time_display: str = ""


def estimate_crack_time_seconds(entropy_bits: float) -> float:
    """
    Estimate the average seconds an offline attacker needs to guess
    a password with the given entropy. On average an attacker finds
    the password halfway through the search space, so the expected
    number of guesses is 2 ** (entropy_bits - 1).
    """
    if entropy_bits <= 0:
        return 0.0
    if entropy_bits > 1024:
        # 2 ** entropy no longer fits in a float beyond this point,
        # and raising it anyway crashes with OverflowError on very
        # long passwords. The exact figure is meaningless at that
        # scale regardless: the display already tops out at "over a
        # trillion years", which format_crack_time returns for inf.
        return math.inf
    return (2 ** (entropy_bits - 1)) / OFFLINE_GUESSES_PER_SECOND


def _plural(value: int, unit: str) -> str:
    """Format a count with its unit, singular when the count is 1."""
    if value == 1:
        return f"{value} {unit}"
    return f"{value} {unit}s"


def format_crack_time(seconds: float) -> str:
    """Format a crack time in seconds as a short human phrase."""
    if seconds < 1:
        return "less than a second"
    if seconds < 60:
        return _plural(int(seconds), "second")
    if seconds < 3600:
        minutes = round(seconds / 60)
        if minutes < 60:
            return _plural(minutes, "minute")
        # 59.5 minutes or more rounds to 60, which is an hour.
        return "1 hour"
    if seconds < 86400:
        hours = round(seconds / 3600)
        if hours < 24:
            return _plural(hours, "hour")
        # 23.5 hours or more rounds to 24, which is a day.
        return "1 day"
    if seconds < 31_536_000:
        days = round(seconds / 86400)
        if days < 365:
            return _plural(days, "day")
        # 364.5 days or more rounds to 365, which is a year.
        return "1 year"
    years = seconds / 31_536_000
    if years < 1000:
        rounded_years = round(years)
        if rounded_years < 1000:
            return _plural(rounded_years, "year")
        # 999.5 years or more rounds to 1000, the thousand
        # years scale used below.
        return "1.0 thousand years"
    if years < 1_000_000:
        return f"{years / 1000:.1f} thousand years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f} million years"
    if years < 1_000_000_000_000:
        return f"{years / 1_000_000_000:.1f} billion years"
    return "over a trillion years"


def _detect_pool_size(password: str) -> int:
    """
    Determine the total character pool size based on which character
    classes actually appear in the password. This is the core idea
    behind entropy-based scoring: strength depends on how large a
    space an attacker must search, not on arbitrary rule-checking.
    """
    # Unicode aware class checks: a letter like "ä" is a lowercase
    # letter, not a symbol, and counting it as one both inflated the
    # pool and produced a false "no lowercase" reason.
    pool = 0
    if any(char.islower() for char in password):
        pool += POOL_LOWERCASE
    if any(char.isupper() for char in password):
        pool += POOL_UPPERCASE
    if any(char.isdigit() for char in password):
        pool += POOL_DIGITS
    if any(not char.isalnum() for char in password):
        pool += POOL_SYMBOLS
    return pool


def _calculate_entropy(password: str, pool_size: int) -> float:
    """
    Estimate password entropy in bits: log2(pool_size ^ length).

    This answers "how many guesses would a brute-force attacker need,
    in the worst case, assuming they know the character pool but not
    the password itself?" Higher entropy means exponentially more
    guesses required. This is a standard, widely-used approximation —
    not a perfect model of real-world cracking (which also accounts
    for dictionary attacks, patterns, and known leaked passwords),
    which is why it's combined with the common-password check below.
    """
    if pool_size == 0 or len(password) == 0:
        return 0.0
    return len(password) * math.log2(pool_size)


def _label_strength(entropy_bits: float, is_common: bool,
                    has_pattern: bool = False) -> str:
    """
    Convert a raw entropy number into a human-readable label.
    Thresholds are based on commonly cited entropy guidelines:
    under 28 bits is crackable in seconds/minutes, 60+ bits is
    considered strong against offline brute-force attacks.

    A detected pattern (a repeated run or a simple sequence) caps
    the label at "Weak", no matter how high the raw entropy is.
    The raw entropy estimate assumes every character is chosen
    independently, so it overstates passwords like "aaaaaaaaaaaa"
    (56.4 bits on paper, labelled "Moderate" before this cap) that
    guessing tools try early precisely because of the pattern.
    """
    if is_common:
        return "Very Weak"
    if entropy_bits < 28:
        label = "Very Weak"
    elif entropy_bits < 36:
        label = "Weak"
    elif entropy_bits < 60:
        label = "Moderate"
    elif entropy_bits < 80:
        label = "Strong"
    else:
        label = "Very Strong"
    if has_pattern and label not in ("Very Weak", "Weak"):
        return "Weak"
    return label


def _find_repeated_run(password: str) -> str | None:
    """
    Return the first run of the same character repeated 3 or more
    times in a row (for example "aaa"), or None. The whole run is
    returned, so "aaaaa" reports five repeats, not three. Attackers
    try these early, and the plain entropy estimate does not account
    for them.
    """
    run_char = ""
    run_length = 0
    for char in password:
        if char == run_char:
            run_length += 1
        else:
            if run_length >= 3:
                return run_char * run_length
            run_char = char
            run_length = 1
    if run_length >= 3:
        return run_char * run_length
    return None



def _find_repeated_block(password: str) -> str | None:
    """
    Return a short block repeated back to back, such as "abc" in
    "abcabcabc" or "xy" in "xyxyxy", or None. A two character block
    must repeat three times and a longer block twice, so ordinary
    words that happen to share letters are not flagged. Guessing
    tools try repeated blocks early, and the plain entropy estimate
    treats every copy as fresh randomness.
    """
    lowered = password.lower()
    for block_length in range(2, len(lowered) // 2 + 1):
        needed = 3 if block_length == 2 else 2
        for start in range(len(lowered) - block_length * needed + 1):
            block = lowered[start:start + block_length]
            if len(set(block)) == 1:
                continue
            if lowered[start:start + block_length * needed] == block * needed:
                return block
    return None

_SEQUENCE_SOURCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    # QWERTY keyboard rows, left to right. A walk along one row
    # ("qwerty", "asdf", "zxcv") is as guessable as "abc" or "123".
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    # Diagonal walks down the keyboard, number row to letter rows.
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
)


def _find_sequence(password: str) -> str | None:
    """
    Return the first simple sequence of 3 or more characters, such
    as "abc", "cba", "123", "321", "qwe" or "1qa", or None. Case is
    ignored, so "XyZ" is caught as well.
    """
    lowered = password.lower()
    for start in range(len(lowered) - 2):
        window = lowered[start:start + 3]
        for source in _SEQUENCE_SOURCES:
            if window in source or window[::-1] in source:
                return window
    return None


_YEAR_PATTERN = re.compile(r"(?:19|20)\d{2}")


def _find_year(password: str) -> str | None:
    """
    Return the first four digit calendar year from 1900 to 2099 in
    the password, or None. People build passwords around birth
    years and other memorable dates, so guessing tools try years
    early, and the plain entropy estimate does not account for it.
    """
    match = _YEAR_PATTERN.search(password)
    if match:
        return match.group(0)
    return None


_DATE_PATTERN = re.compile(
    r"(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}"
    r"|(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r"|(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d{2})"
)


def _find_date(password: str) -> str | None:
    """
    Return a calendar date embedded in the password, such as
    "1998-05-12", "12/05/1998" or "19980512", or None. Birthdays and
    anniversaries are among the first guesses in a targeted attack,
    and the plain entropy estimate does not account for them. A bare
    year is left to _find_year so it is only reported once.
    """
    match = _DATE_PATTERN.search(password)
    if match:
        return match.group(0)
    return None


def analyze_password(password: str) -> AnalysisResult:
    """
    Analyze a password and return a structured strength assessment.

    Args:
        password: The password string to analyze.

    Returns:
        An AnalysisResult with entropy, pool size, a strength label,
        and a list of human-readable reasons explaining the result.
    """
    reasons: list[str] = []
    is_common = password.lower() in COMMON_PASSWORDS
    is_leet_variant = (
        not is_common
        and _normalize_leetspeak(password) in COMMON_PASSWORDS
    )
    # Appending digits or symbols to a common password ("password123!",
    # "p@ssw0rd99") is the first variation cracking dictionaries try,
    # so the core left after stripping that suffix is checked too.
    core = password.rstrip("0123456789!@#$%^&*._-")
    is_suffix_variant = (
        not is_common
        and not is_leet_variant
        and 0 < len(core) < len(password)
        and (
            core.lower() in COMMON_PASSWORDS
            or _normalize_leetspeak(core) in COMMON_PASSWORDS
        )
    )
    # Reversing a common password ("drowssap") is a standard rule in
    # cracking dictionaries, so the reversed string is checked too,
    # with leetspeak undone first.
    is_reversed_variant = (
        not is_common
        and not is_leet_variant
        and not is_suffix_variant
        and _normalize_leetspeak(password)[::-1] in COMMON_PASSWORDS
    )
    if is_leet_variant or is_suffix_variant or is_reversed_variant:
        is_common = True

    if is_leet_variant:
        reasons.append("This is a leetspeak variant of one of the most commonly used passwords and would be guessed instantly.")
    elif is_reversed_variant:
        reasons.append("This is a common password written backwards, a variation guessing tools try first.")
    elif is_suffix_variant:
        reasons.append("This is a common password with digits or symbols appended, a variation guessing tools try first.")
    elif is_common:
        reasons.append("This is one of the most commonly used passwords and would be guessed instantly.")

    pool_size = _detect_pool_size(password)
    entropy_bits = _calculate_entropy(password, pool_size)

    if len(password) < 8:
        reasons.append(f"Only {len(password)} characters long — under 8 characters is considered too short.")
    if not any(char.isupper() for char in password):
        reasons.append("No uppercase letters — reduces the character pool an attacker must search.")
    if not any(char.islower() for char in password):
        reasons.append("No lowercase letters — reduces the character pool an attacker must search.")
    if not any(char.isdigit() for char in password):
        reasons.append("No digits — reduces the character pool an attacker must search.")
    if not any(not char.isalnum() for char in password):
        reasons.append("No symbols — adding symbols significantly increases the character pool.")

    repeated = _find_repeated_run(password)
    if repeated:
        reasons.append(
            f"Repeats the character '{repeated[0]}' {len(repeated)} times in a row, "
            "a pattern guessing tools try early."
        )
    block = _find_repeated_block(password)
    if block:
        reasons.append(
            f"Repeats the block '{block}' back to back, "
            "a pattern guessing tools try early."
        )
    sequence = _find_sequence(password)
    if sequence:
        reasons.append(
            f"Contains the simple sequence '{sequence}', "
            "which guessing tools try early."
        )
    date = _find_date(password)
    if date:
        reasons.append(
            f"Contains the date {date}, "
            "which guessing tools try early."
        )
    year = None if date else _find_year(password)
    if year:
        reasons.append(
            f"Contains the year {year}, "
            "which guessing tools try early."
        )

    if not reasons:
        reasons.append("Good length and character variety across multiple character classes.")

    has_pattern = (
        repeated is not None or block is not None
        or sequence is not None or year is not None or date is not None
    )
    suggestions: list[str] = []
    if is_common:
        suggestions.append("Pick something unrelated to any common password, a passphrase of random words works well.")
    if len(password) < 12:
        suggestions.append("Make it at least 12 characters, length adds more strength than extra symbols.")
    if repeated or block:
        suggestions.append("Remove the repeated part, repetition adds length without adding guesswork.")
    if sequence:
        suggestions.append("Break up the simple sequence with unrelated characters.")
    if date or year:
        suggestions.append("Drop the date or year, personal dates are guessed early.")
    if not any(char.isdigit() for char in password) and len(password) < 16:
        suggestions.append("Add a digit, or lengthen the password into a passphrase instead.")

    label = _label_strength(entropy_bits, is_common, has_pattern=has_pattern)

    if is_common:
        crack_seconds = 0.0
        crack_display = "instantly, it appears in every cracking dictionary"
    else:
        crack_seconds = estimate_crack_time_seconds(entropy_bits)
        crack_display = format_crack_time(crack_seconds)

    return AnalysisResult(
        entropy_bits=round(entropy_bits, 1),
        pool_size=pool_size,
        strength_label=label,
        reasons=reasons,
        suggestions=suggestions,
        is_common_password=is_common,
        crack_time_seconds=crack_seconds,
        crack_time_display=crack_display,
    )
