# Password Strength Analyzer & Generator

A command line tool that scores password strength using entropy math, not naive rule counting and explains exactly why a password is weak or strong. Can also generate cryptographically secure random passwords.

## Demo

```
$ python main.py check --password "correcthorsebatterystaple"

Strength: Very Strong
Estimated entropy: 117.5 bits
Character pool size: 26
Estimated time to crack: over a trillion years (offline attack, fast hash)

Details:
  - Good length and character variety across multiple character classes.

$ python main.py generate --length 20

Generated password: cFHq1k(4t?@[I#c"RDyR
Strength: Very Strong (131.1 bits of entropy)
```

## Why entropy instead of naive rules?

Most password checkers score strength with simple rule counting: "+1 point for a number, +1 for a symbol." This produces misleading results. A short password like `Xy9!` can look "complex" while a long passphrase like `correcthorsebatterystaple` gets flagged as weak for having no symbols, even though the passphrase would actually take far longer to brute-force.

This tool instead estimates entropy: `length × log2(character_pool_size)`, which measures how large a search space an attacker must brute force through. Length matters more than most people expect this tool will correctly tell you so.

## Features

- **Entropy based scoring** (Very Weak → Very Strong), not arbitrary point counting
- **Estimated crack time** translates entropy into a realistic offline cracking time (average case at 10 billion guesses per second)
- **Pattern detection** flags repeated characters ("aaa"), repeated blocks ("abcabcabc"), simple sequences ("abc", "321"), keyboard walks ("qwerty", "1qaz"), and calendar years (1900 to 2099) that pure entropy math would miss
- **Common password detection** instantly flags passwords from a list of 54 commonly used passwords, including leetspeak variants like `p@ssw0rd` and appended suffixes like `Password123!`
- **JSON output** `check --json` and `generate --json` print machine readable output for scripting
- **CI gate** `check --fail-under 60` exits nonzero when entropy is below the threshold
- **Human readable explanations** every result includes specific reasons, not just a score
- **Secure password generation** uses Python's `secrets` module (cryptographically secure, unlike the standard `random` module)
- **Guaranteed character variety** in generated passwords always includes at least one lowercase, uppercase, and digit (and symbol, unless disabled)
- **Date and reversed password detection** flags embedded dates like `1998-05-12` and reversed common passwords like `drowssap`
- **Passphrase generation** `generate --passphrase --words 6` builds a passphrase from a built in 64 word list, fully offline
- **Batch check** `batch --file passwords.txt` scores one password per line without printing them back, for audits and CI
- **Actionable suggestions** every weak result says what to change, not only why it is weak
- **Hidden input option** analyzes a password without it ever appearing on screen or in shell history
- **Installable as a real CLI tool** via `pyproject.toml`. Run `password-analyzer` directly after installing, no need to `cd` into the project folder

## Tech Stack

- Python 3.9+
- `re` (regex) — character class detection
- `math` — entropy calculation
- `secrets` — cryptographically secure random generation
- `dataclasses` — structured result objects
- `argparse` (with subcommands) — CLI interface
- `pyproject.toml` / `setuptools` — package installation

## Getting Started

### Prerequisites
- Python 3.9 or higher (standard library only, with no external dependencies)

### Installation

**Option 1: run directly**
```bash
git clone https://github.com/MugdhoAI/password-analyzer
cd password-analyzer
python main.py check --password "test123"
```

**Option 2: install as a CLI tool**
```bash
cd password-analyzer
pip install -e .
password-analyzer check --password "test123"
```

### Usage
```bash
# Analyze a password
python main.py check --password "mypassword123"

# Analyze and print the result as JSON (for scripts)
python main.py check --password "mypassword123" --json

# Analyze without exposing the password as a CLI argument (prompts securely)
python main.py check

# Generate a strong 20 character password
python main.py generate --length 20

# Generate without symbols
python main.py generate --length 16 --no-symbols

# Generate without easily confused characters (I, l, 1, O, 0)
python main.py generate --length 16 --exclude-ambiguous

# Generate three passwords at once
python main.py generate --length 16 --count 3

# Generate as JSON, or fail a script when a password is too weak
python main.py generate --length 16 --count 3 --json
python main.py check --password "mypassword123" --fail-under 60

# Generate a passphrase, or leave out characters a site rejects
python main.py generate --passphrase --words 6
python main.py generate --length 16 --exclude "'\\"

# Score a file of passwords, one per line, without echoing them
python main.py batch --file passwords.txt --fail-under 60
```

## Project Structure
```
password-analyzer/
├── main.py                # CLI entry point with check/generate subcommands
├── src/
│   ├── analyzer.py         # Entropy calculation and strength scoring
│   └── generator.py         # Secure random password generation
├── tests/
│   └── test_main.py          # Unit tests for both modules
├── pyproject.toml
├── CHANGELOG.md
└── .gitignore
```

## Running Tests
```bash
python -m pytest -q
```

99 tests cover the analyzer, generator, and both CLI commands.

## What I Learned

The main insight behind this project is that password strength is fundamentally about search space size (entropy), not surface level "complexity." I also learned the real difference between Python's `random` module and `secrets` module `random` is deterministic enough to be predictable by an attacker who studies its output, while `secrets` draws from the operating system's cryptographic randomness source, which matters for anything security-related. Packaging with `pyproject.toml` also taught me that a config file looking correct isn't the same as it actually working my first attempt at `[project.scripts]` failed silently until I tested the installed command from a separate directory and caught a missing `py-modules` declaration.

## Future Improvements
- [ ] Check against a larger local common-password dataset, keeping the tool fully offline
- [x] Estimate realistic crack time (in seconds/days/years) instead of just raw entropy bits
- [ ] Optional GUI or web interface

## Author
**Mugdho (All Asmaul Husnain)**
[GitHub](https://github.com/MugdhoAI) | [LinkedIn](https://linkedin.com/in/mugdhoai)
