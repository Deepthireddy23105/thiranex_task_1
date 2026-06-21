from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from password_analyzer import PasswordHistoryStore, analyze_password, generate_stronger_password


class PasswordAnalyzerTests(unittest.TestCase):
    def test_common_short_password_scores_low(self) -> None:
        analysis = analyze_password("password")
        self.assertLess(analysis.score, 50)
        self.assertTrue(analysis.common_password)
        self.assertGreaterEqual(len(analysis.suggestions), 1)

    def test_strong_password_scores_high(self) -> None:
        analysis = analyze_password("S3cur3!Passphrase#2026")
        self.assertGreaterEqual(analysis.score, 70)
        self.assertIn(analysis.complexity_classes, {3, 4})

    def test_history_store_detects_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PasswordHistoryStore(Path(temp_dir) / "history.sqlite3")
            store.record_password("alice", "ReuseMe!234")

            reused = analyze_password(
                "ReuseMe!234",
                history_store=store,
                user_id="alice",
            )

            self.assertTrue(reused.reused_in_history)
            self.assertLess(reused.score, 80)

    def test_generated_alternative_looks_password_like(self) -> None:
        alternative = generate_stronger_password("weak")
        self.assertGreaterEqual(len(alternative), 10)
        self.assertRegex(alternative, r"[A-Za-z]")
        self.assertRegex(alternative, r"\d")


if __name__ == "__main__":
    unittest.main()
