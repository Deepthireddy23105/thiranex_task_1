from __future__ import annotations

import base64
import hmac
import re
import secrets
import sqlite3
from dataclasses import dataclass
from hashlib import pbkdf2_hmac
from pathlib import Path
from typing import Iterable


COMMON_PASSWORDS = {
    "password",
    "123456",
    "123456789",
    "qwerty",
    "letmein",
    "admin",
    "welcome",
    "iloveyou",
    "football",
    "monkey",
}

WORD_BANK = (
    "amber",
    "atlas",
    "bamboo",
    "brisk",
    "cinder",
    "dynamo",
    "ember",
    "fable",
    "harbor",
    "lattice",
    "meadow",
    "nova",
    "otter",
    "pulse",
    "quartz",
    "ripple",
    "signal",
    "tundra",
    "violet",
    "zenith",
)


@dataclass(frozen=True)
class PasswordAnalysis:
    password: str
    score: int
    strength: str
    length_ok: bool
    complexity_classes: int
    unique_character_ratio: float
    reused_in_history: bool
    common_password: bool
    suggestions: tuple[str, ...]
    alternative: str


class PasswordHistoryStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS password_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    iterations INTEGER NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_password_history_user_id ON password_history(user_id)"
            )

    @staticmethod
    def _derive_hash(password: str, salt: bytes, iterations: int) -> bytes:
        return pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)

    def record_password(self, user_id: str, password: str, iterations: int = 310_000) -> None:
        salt = secrets.token_bytes(16)
        hash_bytes = self._derive_hash(password, salt, iterations)
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO password_history (user_id, password_hash, salt, iterations)
                VALUES (?, ?, ?, ?)
                """,
                (
                    user_id,
                    base64.b64encode(hash_bytes).decode("ascii"),
                    base64.b64encode(salt).decode("ascii"),
                    iterations,
                ),
            )

    def password_was_used(self, user_id: str, password: str) -> bool:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT password_hash, salt, iterations
                FROM password_history
                WHERE user_id = ?
                ORDER BY id DESC
                """,
                (user_id,),
            ).fetchall()

        for row in rows:
            salt = base64.b64decode(row["salt"])
            iterations = int(row["iterations"])
            expected_hash = base64.b64decode(row["password_hash"])
            derived_hash = self._derive_hash(password, salt, iterations)
            if hmac.compare_digest(derived_hash, expected_hash):
                return True

        return False


def analyze_password(
    password: str,
    *,
    history_store: PasswordHistoryStore | None = None,
    user_id: str | None = None,
    common_passwords: Iterable[str] = COMMON_PASSWORDS,
) -> PasswordAnalysis:
    suggestions: list[str] = []
    score = 0

    length = len(password)
    length_ok = length >= 12
    if length >= 16:
        score += 30
    elif length >= 12:
        score += 24
    elif length >= 8:
        score += 14
        suggestions.append("Increase the password to at least 12 characters.")
    else:
        score += 4
        suggestions.append("Use at least 12 characters for better resistance to guessing attacks.")

    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))
    complexity_classes = sum((has_lower, has_upper, has_digit, has_symbol))

    if complexity_classes == 4:
        score += 30
    elif complexity_classes == 3:
        score += 22
    elif complexity_classes == 2:
        score += 12
        suggestions.append("Add another character type such as uppercase letters, symbols, or digits.")
    else:
        score += 4
        suggestions.append("Mix uppercase letters, lowercase letters, digits, and symbols.")

    if length:
        unique_character_ratio = len(set(password)) / length
    else:
        unique_character_ratio = 0.0

    repeated_characters = re.search(r"(.)\1{2,}", password) is not None
    repeated_pattern = re.search(r"(.{2,})\1+", password) is not None
    common_password = password.lower() in {entry.lower() for entry in common_passwords}
    reused_in_history = bool(
        history_store and user_id and history_store.password_was_used(user_id, password)
    )

    uniqueness_score = 30
    if unique_character_ratio < 0.5:
        uniqueness_score -= 12
        suggestions.append("Avoid repeated characters and obvious patterns.")
    if repeated_characters or repeated_pattern:
        uniqueness_score -= 10
        suggestions.append("Remove repeated runs or copied chunks like abcabc.")
    if common_password:
        uniqueness_score -= 14
        suggestions.append("Do not use common passwords or predictable variants.")
    if reused_in_history:
        uniqueness_score -= 18
        suggestions.append("Pick a password that has not been used before for this account.")

    score += max(0, uniqueness_score)
    score = min(score, 100)

    if score >= 85:
        strength = "very strong"
    elif score >= 70:
        strength = "strong"
    elif score >= 50:
        strength = "moderate"
    else:
        strength = "weak"

    if not suggestions:
        suggestions.append("This password looks well balanced; keep it unique and store it in a password manager.")

    alternative = generate_stronger_password(password)
    return PasswordAnalysis(
        password=password,
        score=score,
        strength=strength,
        length_ok=length_ok,
        complexity_classes=complexity_classes,
        unique_character_ratio=round(unique_character_ratio, 2),
        reused_in_history=reused_in_history,
        common_password=common_password,
        suggestions=tuple(dict.fromkeys(suggestions)),
        alternative=alternative,
    )


def generate_stronger_password(password: str | None = None) -> str:
    words = [secrets.choice(WORD_BANK) for _ in range(4)]
    number = secrets.randbelow(90) + 10
    symbol = secrets.choice("!@#$%&*?")
    if password and len(password) >= 12:
        return f"{words[0].title()}-{words[1]}-{words[2].title()}-{number}{symbol}"
    return f"{words[0].title()}-{words[1]}-{words[2].title()}-{words[3]}-{number}{symbol}"


def format_analysis(analysis: PasswordAnalysis) -> str:
    lines = [
        f"Score: {analysis.score}/100 ({analysis.strength})",
        f"Length check: {'pass' if analysis.length_ok else 'needs work'}",
        f"Complexity classes: {analysis.complexity_classes}/4",
        f"Character uniqueness: {analysis.unique_character_ratio:.2f}",
        f"Common password: {'yes' if analysis.common_password else 'no'}",
        f"Reused in history: {'yes' if analysis.reused_in_history else 'no'}",
        "Suggestions:",
    ]
    lines.extend(f"- {suggestion}" for suggestion in analysis.suggestions)
    lines.append(f"Stronger alternative: {analysis.alternative}")
    return "\n".join(lines)
