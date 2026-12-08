# Changelog

## 1.1.0 (2026-12-08)

- Catch leetspeak variants of common passwords (for example `p@ssw0rd`) in the common password check.
- Flag calendar years from 1900 to 2099 as a pattern that caps the strength label, like repeated runs and sequences.
- Add a `--json` option to the `check` command for scripting.
- Fix crack time display rounding up into the next unit: 3599 seconds now reads "1 hour", not "60 minutes".
- Fix the analyzer failing to import on Python 3.9, which the package metadata has always claimed to support.

## 1.0.0

- Initial release: entropy based scoring, crack time estimates, pattern and common password detection, secure password generation, installable CLI.
