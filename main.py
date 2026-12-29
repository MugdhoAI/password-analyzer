#!/usr/bin/env python3
"""
Password Strength Analyzer & Generator
----------------------------------------
Scores password strength using entropy math (not naive rule-counting),
explains why a password is weak or strong, and can generate strong
random passwords on request.

Usage:
    python main.py check --password "mypassword123"
    python main.py check --password "mypassword123" --json
    python main.py check --password "mypassword123" --fail-under 60
    python main.py generate --length 20
    python main.py generate --length 12 --no-symbols
    python main.py generate --length 16 --count 3
    python main.py generate --length 16 --count 3 --json
"""

import argparse
import getpass
import json
import math
import sys

from src.analyzer import analyze_password
from src.generator import generate_passphrase, generate_password


def run_check(args: argparse.Namespace) -> None:
    """Handle the 'check' subcommand: analyze a password's strength."""
    password = args.password
    if password is None:
        # Prompt securely (input is hidden) rather than requiring the
        # password to be typed as a plain command-line argument, which
        # would otherwise be visible in shell history and process lists.
        password = getpass.getpass("Enter password to analyze (input hidden): ")

    if args.fail_under is not None and args.fail_under < 0:
        print("Error: --fail-under must be at least 0.")
        sys.exit(2)

    result = analyze_password(password)

    if args.json:
        # JSON output for scripting. An infinite crack time (very
        # long passwords) has no JSON representation, so it is
        # reported as null; the display string still describes it.
        print(json.dumps({
            "strength_label": result.strength_label,
            "entropy_bits": result.entropy_bits,
            "pool_size": result.pool_size,
            "is_common_password": result.is_common_password,
            "crack_time_seconds": (
                None if math.isinf(result.crack_time_seconds)
                else result.crack_time_seconds
            ),
            "crack_time_display": result.crack_time_display,
            "reasons": result.reasons,
            "suggestions": result.suggestions,
        }, indent=2))
    else:

        print(f"\nStrength: {result.strength_label}")
        print(f"Estimated entropy: {result.entropy_bits} bits")
        print(f"Character pool size: {result.pool_size}")
        print(f"Estimated time to crack: {result.crack_time_display} "
              f"(offline attack, fast hash)")
        print("\nDetails:")
        for reason in result.reasons:
            print(f"  - {reason}")
        if result.suggestions:
            print("\nSuggestions:")
            for suggestion in result.suggestions:
                print(f"  - {suggestion}")

    # For scripts and CI gates: report first, then fail the command
    # when the password is under the required entropy.
    if args.fail_under is not None and result.entropy_bits < args.fail_under:
        sys.exit(1)


def run_batch(args: argparse.Namespace) -> None:
    """
    Handle the 'batch' subcommand: score one password per line from
    a file or standard input. Passwords are never printed back, only
    line numbers, labels and entropy, so the output is safe to keep
    in a log. Exits 1 when any line is below --fail-under.
    """
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as handle:
                lines = handle.read().splitlines()
        except OSError as e:
            print(f"Error: cannot read {args.file}: {e.strerror}")
            sys.exit(2)
    else:
        lines = sys.stdin.read().splitlines()
    entries = [(number, line) for number, line in enumerate(lines, 1)
               if line.strip()]
    if not entries:
        print("Error: no passwords to check.")
        sys.exit(2)
    rows = []
    failed = False
    for number, password in entries:
        result = analyze_password(password)
        rows.append({
            "line": number,
            "strength_label": result.strength_label,
            "entropy_bits": result.entropy_bits,
            "is_common_password": result.is_common_password,
        })
        if (args.fail_under is not None
                and result.entropy_bits < args.fail_under):
            failed = True
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(f"line {row['line']}: {row['strength_label']} "
                  f"({row['entropy_bits']} bits)")
        weakest = min(rows, key=lambda row: row["entropy_bits"])
        print(f"\nChecked {len(rows)} passwords, weakest is line "
              f"{weakest['line']} at {weakest['entropy_bits']} bits.")
    if failed:
        sys.exit(1)


def run_generate(args: argparse.Namespace) -> None:
    """Handle the 'generate' subcommand: create a strong password."""
    if args.count < 1:
        print("Error: --count must be at least 1.")
        sys.exit(1)
    if args.count > 1000:
        print("Error: --count must be at most 1000.")
        sys.exit(1)

    generated = []
    for _ in range(args.count):
        if getattr(args, "passphrase", False):
            try:
                password = generate_passphrase(
                    word_count=getattr(args, "words", 6), separator=getattr(args, "separator", "-"))
            except ValueError as e:
                print(f"Error: {e}")
                sys.exit(1)
            generated.append((password, analyze_password(password)))
            continue
        try:
            password = generate_password(
                length=args.length,
                use_symbols=not args.no_symbols,
                exclude_ambiguous=args.exclude_ambiguous,
                exclude_characters=getattr(args, "exclude", ""),
            )
        except ValueError as e:
            print(f"Error: {e}")
            sys.exit(1)

        result = analyze_password(password)
        generated.append((password, result))

    if args.json:
        print(json.dumps([
            {
                "password": password,
                "strength_label": result.strength_label,
                "entropy_bits": result.entropy_bits,
            }
            for password, result in generated
        ], indent=2))
        return

    for password, result in generated:
        print(f"\nGenerated password: {password}")
        print(f"Strength: {result.strength_label} ({result.entropy_bits} bits of entropy)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze password strength or generate a strong random password."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="Analyze the strength of a password.")
    check_parser.add_argument(
        "--password", default=None,
        help="Password to analyze. If omitted, you'll be prompted securely (input hidden)."
    )
    check_parser.add_argument(
        "--json", action="store_true",
        help="Print the analysis as JSON instead of the text report."
    )
    check_parser.add_argument(
        "--fail-under", type=float, default=None, metavar="BITS",
        help="Exit with status 1 if the entropy is below BITS, "
             "for use in scripts and CI gates."
    )
    check_parser.set_defaults(func=run_check)

    batch_parser = subparsers.add_parser(
        "batch",
        help="Score one password per line from a file or stdin, "
             "without printing the passwords back."
    )
    batch_parser.add_argument(
        "--file", default=None,
        help="File with one password per line. Default: read stdin."
    )
    batch_parser.add_argument(
        "--json", action="store_true",
        help="Print the results as JSON instead of text."
    )
    batch_parser.add_argument(
        "--fail-under", type=float, default=None, metavar="BITS",
        help="Exit with status 1 if any password is below BITS."
    )
    batch_parser.set_defaults(func=run_batch)

    generate_parser = subparsers.add_parser("generate", help="Generate a strong random password.")
    generate_parser.add_argument(
        "--length", type=int, default=16,
        help="Length of the generated password. Default: 16."
    )
    generate_parser.add_argument(
        "--no-symbols", action="store_true",
        help="Exclude symbols from the generated password."
    )
    generate_parser.add_argument(
        "--count", type=int, default=1,
        help="How many passwords to generate. Default: 1."
    )
    generate_parser.add_argument(
        "--json", action="store_true",
        help="Print the generated passwords as JSON instead of text."
    )
    generate_parser.add_argument(
        "--exclude", default="", metavar="CHARS",
        help="Extra characters to leave out, for sites that reject "
             "specific symbols."
    )
    generate_parser.add_argument(
        "--exclude-ambiguous", action="store_true",
        help="Leave out easily confused characters (I, l, 1, O, 0)."
    )
    generate_parser.add_argument(
        "--passphrase", action="store_true",
        help="Generate a passphrase of random words instead of a "
             "character password."
    )
    generate_parser.add_argument(
        "--words", type=int, default=6,
        help="Words in a passphrase. Default: 6."
    )
    generate_parser.add_argument(
        "--separator", default="-",
        help="Separator between passphrase words. Default: -"
    )
    generate_parser.set_defaults(func=run_generate)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
