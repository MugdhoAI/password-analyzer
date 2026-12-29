"""
generator.py

Generates strong random passwords. This is the only module that
imports Python's `secrets` module — kept separate from analyzer.py
so the analysis logic has zero dependency on how passwords are
created, and can analyze any password regardless of its origin.
"""

import string
import secrets


# Characters that are easy to confuse when a password is read aloud
# or typed from a printed note: lowercase L, capital I, digit 1,
# capital O, digit 0.
AMBIGUOUS_CHARACTERS = "Il1O0"


def _pool(characters: str, exclude_ambiguous: bool) -> str:
    """Return a character pool, optionally without ambiguous characters."""
    if exclude_ambiguous:
        return "".join(c for c in characters if c not in AMBIGUOUS_CHARACTERS)
    return characters


def generate_password(length: int = 16, use_symbols: bool = True,
                      exclude_ambiguous: bool = False,
                      exclude_characters: str = "") -> str:
    """
    Generate a cryptographically secure random password.

    Args:
        length: Desired password length. Minimum enforced at 8.
        use_symbols: Whether to include punctuation symbols in the
            character pool, in addition to letters and digits.
        exclude_ambiguous: Whether to leave out characters that are
            easy to confuse (I, l, 1, O, 0), useful when a password
            must be typed from a printed note or read aloud.
        exclude_characters: Extra characters to leave out, for sites
            that reject specific symbols. Every character class must
            keep at least one character after exclusion.

    Returns:
        A randomly generated password string guaranteed to contain
        at least one lowercase letter, one uppercase letter, one
        digit, and (if use_symbols) one symbol.

    Raises:
        ValueError: If length is below 8 or above 1024, or the
            excluded characters remove a whole character class.
    """
    if length < 8:
        raise ValueError("Password length must be at least 8 characters for reasonable security.")
    if length > 1024:
        raise ValueError("Password length must be at most 1024 characters.")

    def pool(characters: str) -> str:
        kept = _pool(characters, exclude_ambiguous)
        return "".join(c for c in kept if c not in exclude_characters)

    classes = [pool(string.ascii_lowercase), pool(string.ascii_uppercase),
               pool(string.digits)]
    if use_symbols:
        classes.append(pool(string.punctuation))
    if any(not characters for characters in classes):
        raise ValueError(
            "Excluded characters remove a whole character class, "
            "leave at least one character in each class."
        )
    alphabet = "".join(classes)

    # Guarantee at least one character from each required class, so a
    # long random draw can't unluckily skip a whole category (e.g. an
    # all-lowercase result from pure chance, however unlikely).
    required = [secrets.choice(characters) for characters in classes]

    remaining_length = length - len(required)
    remaining = [secrets.choice(alphabet) for _ in range(remaining_length)]

    password_chars = required + remaining
    # Shuffle so the guaranteed characters aren't predictably at the
    # start of the password — secrets.SystemRandom gives a
    # cryptographically secure shuffle, unlike random.shuffle().
    secrets.SystemRandom().shuffle(password_chars)

    return "".join(password_chars)


# A small built in word list for passphrases. Sixty four words give
# exactly 6 bits of entropy per word, so a six word passphrase carries
# about 36 bits before any separator or digit is counted. The list is
# deliberately short and fully offline, no dataset is downloaded.
PASSPHRASE_WORDS = (
    "anchor", "apple", "arrow", "atlas", "bamboo", "basket", "beacon",
    "birch", "breeze", "bridge", "cabin", "candle", "canyon", "cedar",
    "cliff", "cloud", "cobalt", "comet", "copper", "coral", "crane",
    "delta", "desert", "dolphin", "ember", "falcon", "fern", "fjord",
    "flint", "forest", "glacier", "granite", "harbor", "hazel", "heron",
    "island", "ivory", "juniper", "lagoon", "lantern", "larch", "lemon",
    "lighthouse", "magnet", "maple", "marble", "meadow", "mesa", "mist",
    "mosaic", "nickel", "oasis", "ocean", "onyx", "orchard", "otter",
    "pebble", "pine", "quartz", "raven", "reef", "river", "saffron",
    "sierra",
)


def generate_passphrase(word_count: int = 6, separator: str = "-") -> str:
    """
    Generate a passphrase of random words joined by a separator.

    Words are drawn with the secrets module, so each word is an
    independent uniform choice from PASSPHRASE_WORDS.

    Raises:
        ValueError: If word_count is below 3 or above 32.
    """
    if word_count < 3:
        raise ValueError("Passphrase must have at least 3 words.")
    if word_count > 32:
        raise ValueError("Passphrase must have at most 32 words.")
    return separator.join(
        secrets.choice(PASSPHRASE_WORDS) for _ in range(word_count)
    )
