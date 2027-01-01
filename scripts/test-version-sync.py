"""Exercise the version check as a CLI against a disposable demo repository."""

from pathlib import Path
import subprocess
import tempfile
import unittest


CHECK = Path(__file__).with_name("check-version-sync.sh").resolve()
PIN = 'gmcrypto-core = "=2.3.4"'
READMES = ("README.md", "README.zh-CN.md")
GUIDES = ("docs/using-gmcrypto-core.md", "docs/using-gmcrypto-core.zh-CN.md")


class VersionSync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "docs").mkdir()
        self.write("Cargo.toml", f'[dependencies]\nother = "5"\n{PIN}\n')
        self.write("Cargo.lock", '[[package]]\nname = "gmcrypto-core"\nversion = "2.3.4"\n')
        for name in (*READMES, *GUIDES):
            self.write(name, f'```toml\n{PIN}\n```\n')
        for name in ("AGENTS.md", "CLAUDE.md"):
            self.write(name, f'Keep `{PIN}` exact.\n')

    def write(self, name, text):
        (self.root / name).write_text(text, encoding="utf-8")

    def check(self, code, *details):
        run = subprocess.run([CHECK], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(run.returncode, code, run.stdout + run.stderr)
        for detail in details:
            self.assertIn(detail, run.stderr)

    def test_ignores_release_history_and_other_crates(self):
        self.write(READMES[0], f'Previously gmcrypto-core 1.0.0.\n```toml\n{PIN}\nother = "9"\n```\n')
        self.check(0)

    def test_stale_chinese_readme(self):
        self.write(READMES[1], '```toml\ngmcrypto-core = "=2.3.3"\n```')
        self.check(1, "README.zh-CN.md:2", "=2.3.4", "=2.3.3")

    def test_matching_but_stale_translations(self):
        for name in READMES:
            self.write(name, '```toml\ngmcrypto-core = "=2.3.3"\n```')
        self.check(1, *READMES, "=2.3.3", "=2.3.4")

    def test_stale_inline_feature_after_a_correct_pin(self):
        self.write(GUIDES[1], f'```toml\n{PIN}\n```\n'
                   '> `gmcrypto-core = { features = ["aead"], version = "=2.3.2" }`。')
        self.check(1, GUIDES[1] + ":4", "=2.3.2", "=2.3.4")

    def test_stale_lockfile(self):
        self.write("Cargo.lock", '[[package]]\nname = "gmcrypto-core"\nversion = "2.3.3"')
        self.check(1, "Cargo.lock", "2.3.3", "2.3.4")

    def test_missing_locked_package(self):
        self.write("Cargo.lock", '[[package]]\nname = "other"\nversion = "2.3.4"')
        self.check(1, "Cargo.lock", "gmcrypto-core")

    def test_non_exact_manifest(self):
        for value in ("2.3.4", "^2.3.4", "=2.3", "=2.3.*"):
            with self.subTest(value=value):
                self.write("Cargo.toml", f'[dependencies]\ngmcrypto-core = "{value}"\n')
                self.check(1, "Cargo.toml", value)

    def test_ambiguous_lockfile(self):
        self.write("Cargo.lock", '[[package]]\nname = "gmcrypto-core"\nversion = "2.3.4"\n'
                   '[[package]]\nname = "gmcrypto-core"\nversion = "2.3.3"')
        self.check(1, "Cargo.lock", "2.3.3", "2.3.4")

    def test_invalid_toml_identifies_the_input(self):
        for name in ("Cargo.toml", "Cargo.lock"):
            with self.subTest(name=name):
                original = (self.root / name).read_text()
                self.write(name, "[unclosed")
                self.check(1, name)
                self.write(name, original)

    def test_missing_declaration(self):
        self.write("CLAUDE.md", "Keep dependencies current.")
        self.check(1, "CLAUDE.md", "gmcrypto-core")

    def test_loose_contributor_pin(self):
        self.write("AGENTS.md", 'Use `gmcrypto-core = "2.3.4"`.')
        self.check(1, "AGENTS.md", "=2.3.4", "2.3.4")


if __name__ == "__main__":
    unittest.main()
