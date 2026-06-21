from __future__ import annotations

import argparse
from getpass import getpass
from pathlib import Path

from password_analyzer import PasswordHistoryStore, analyze_password, format_analysis


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate password strength, suggest improvements, and optionally check reuse history."
    )
    parser.add_argument("password", nargs="?", help="Password to analyze. If omitted, you will be prompted.")
    parser.add_argument("--db", type=Path, help="SQLite database used to track password history.")
    parser.add_argument("--user-id", help="Account identifier used with the password history database.")
    parser.add_argument(
        "--remember",
        action="store_true",
        help="Store the supplied password in the password history database after analysis.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    password = args.password if args.password is not None else getpass("Enter a password to analyze: ")

    history_store = None
    if args.db:
        if not args.user_id:
            parser.error("--user-id is required when --db is provided")
        history_store = PasswordHistoryStore(args.db)

    analysis = analyze_password(password, history_store=history_store, user_id=args.user_id)
    print(format_analysis(analysis))

    if history_store and args.remember:
        history_store.record_password(args.user_id, password)
        print("Password recorded in the history store for future reuse checks.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
