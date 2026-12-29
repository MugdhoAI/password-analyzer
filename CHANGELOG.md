# Changelog

## 1.3.0 (2026-12-29)

- Flag calendar dates embedded in a password, separated or compact, and cap the strength label.
- Flag reversed common passwords, including reversed leetspeak variants.
- Add `generate --exclude CHARS` for sites that reject specific characters.
- Add `generate --passphrase` with `--words` and `--separator`, from a built in 64 word list.
- Add a `batch` command that scores one password per line from a file or stdin without printing passwords back.
- Add actionable suggestions to check results, in text and JSON output.

## 1.2.0 (2026-12-18)

- Flag repeated blocks such as `abcabcabc` as a guessable pattern that caps the strength label.
- Flag common passwords with digits or symbols appended, such as `Password123!`.
- Add a `--json` option to the `generate` command.
- Add `check --fail-under BITS`, which exits nonzero below the threshold for scripts and CI gates.
- Count unicode letters as letters instead of symbols in the character pool.
- Cap generated length at 1024 and `--count` at 1000 so a typo cannot hang the tool.

## 1.1.0 (2026-12-08)

- Catch leetspeak variants of common passwords (for example `p@ssw0rd`) in the common password check.
- Flag calendar years from 1900 to 2099 as a pattern that caps the strength label, like repeated runs and sequences.
- Add a `--json` option to the `check` command for scripting.
- Fix crack time display rounding up into the next unit: 3599 seconds now reads "1 hour", not "60 minutes".
- Fix the analyzer failing to import on Python 3.9, which the package metadata has always claimed to support.

## 1.0.0

- Initial release: entropy based scoring, crack time estimates, pattern and common password detection, secure password generation, installable CLI.
