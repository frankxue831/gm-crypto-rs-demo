"""Exercise the version check as a CLI against a disposable demo repository."""

from pathlib import Path
import subprocess
import tempfile
import unittest


CHECK = Path(__file__).with_name("check-version-sync.sh").resolve()
PIN = 'gmcrypto-core = "=2.3.4"'
LOCKED = '[[package]]\nname = "gmcrypto-core"\nversion = "2.3.4"\n'
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
OTHER_URL = "https://fixture@example.invalid/index"
READMES = ("README.md", "README.zh-CN.md")
GUIDES = ("docs/using-gmcrypto-core.md", "docs/using-gmcrypto-core.zh-CN.md")


class VersionSync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "docs").mkdir()
        self.write("Cargo.toml", f'[dependencies]\nother = "5"\n{PIN}\n')
        self.write("Cargo.lock", LOCKED + f'source = "{CRATES_IO}"\n')
        for name in (*READMES, *GUIDES):
            self.write(name, f'```toml\n{PIN}\n```\n')
        for name in ("AGENTS.md", "CLAUDE.md"):
            self.write(name, f'Keep `{PIN}` exact.\n')

    def write(self, name, text):
        (self.root / name).write_text(text, encoding="utf-8")

    def write_override(self, table):
        # Keep the direct pin and the pre-override crates.io lockfile valid.
        self.write("Cargo.toml", f'[dependencies]\n{PIN}\n\n{table}\n')

    def check(self, code, *details):
        run = subprocess.run([CHECK], cwd=self.root, capture_output=True, text=True)
        self.assertNotIn(OTHER_URL, run.stdout + run.stderr)
        self.assertNotIn("../local", run.stdout + run.stderr)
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

    def test_crates_io_feature_tables(self):
        for registry in ("", ', registry = "crates-io"'):
            with self.subTest(registry=registry):
                self.write("Cargo.toml", '[dependencies]\nother = { path = "../other" }\n'
                           'gmcrypto-core = { version = "=2.3.4", features = ["aead"]'
                           + registry + ' }\n')
                self.check(0)

    def test_manifest_source_overrides(self):
        for key, value in (
            ("path", '"../local"'),
            ("git", f'"{OTHER_URL}"'),
            ("registry", '"mirror"'),
            ("registry-index", f'"{OTHER_URL}"'),
            ("workspace", "true"),
            ("package", '"another-crate"'),
        ):
            with self.subTest(key=key):
                self.write("Cargo.toml", '[dependencies.gmcrypto-core]\n'
                           f'version = "=2.3.4"\n{key} = {value}\n')
                self.check(1, "Cargo.toml", "gmcrypto-core", key)

    def test_patch_overrides(self):
        for table in (
            '[patch.crates-io]\ngmcrypto-core = { path = "../local" }',
            f'[patch.crates-io]\nalias = {{ package = "gmcrypto-core", git = "{OTHER_URL}" }}',
            f'[patch."{OTHER_URL}"]\ngmcrypto-core = {{ path = "../local" }}',
        ):
            with self.subTest(table=table):
                self.write_override(table)
                self.check(1, "Cargo.toml", "[patch]", "gmcrypto-core")

    def test_replace_overrides(self):
        for package_id in (
            "gmcrypto-core:2.3.4", "gmcrypto-core@2.3.4", "gmcrypto-core 2.3.4",
            f"registry+{OTHER_URL}#gmcrypto-core:2.3.4",
            f"git+{OTHER_URL}#gmcrypto-core@2.3.4",
            f"{OTHER_URL}/gmcrypto-core#2.3.4",
        ):
            with self.subTest(package_id=package_id):
                self.write_override(f'[replace]\n"{package_id}" = {{ path = "../local" }}')
                self.check(1, "Cargo.toml", "[replace]", "gmcrypto-core")

    def test_unrelated_overrides(self):
        for table in (
            '[patch.crates-io]\ngmcrypto-core-extra = { path = "../local" }',
            f'[patch."{OTHER_URL}/gmcrypto-core"]\nalias = {{ package = "other", path = "../local" }}',
            '[replace]\n"gmcrypto-core-extra:2.3.4" = { path = "../local" }',
            f'[replace]\n"{OTHER_URL}/gmcrypto-core#other@2.3.4" = {{ path = "../local" }}',
        ):
            with self.subTest(table=table):
                self.write_override(table)
                self.check(0)

    def test_duplicate_patch_table_does_not_expose_url(self):
        self.write_override(f'[patch."{OTHER_URL}"]\n[patch."{OTHER_URL}"]')
        self.check(1, "Cargo.toml")

    def test_missing_locked_source(self):
        self.write("Cargo.lock", LOCKED + '[[package]]\nname = "other"\n'
                   f'version = "2.3.4"\nsource = "{CRATES_IO}"\n')
        self.check(1, "Cargo.lock", "gmcrypto-core", "missing", "source")

    def test_non_crates_io_locked_source(self):
        for source in (f"git+{OTHER_URL}#abc", f"registry+{OTHER_URL}", CRATES_IO + "-mirror"):
            with self.subTest(source=source):
                self.write("Cargo.lock", LOCKED + f'source = "{source}"\n')
                self.check(1, "Cargo.lock", "gmcrypto-core", "source", "crates.io")

    def test_duplicate_locked_version(self):
        self.write("Cargo.lock", LOCKED + f'source = "{CRATES_IO}"\n' + LOCKED)
        self.check(1, "Cargo.lock", "expected one gmcrypto-core 2.3.4")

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
