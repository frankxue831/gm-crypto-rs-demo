#!/usr/bin/env bash
# Check the crates.io source and compare the pin with the lockfile and docs.
# Run before Cargo can refresh a stale lockfile. Requires Python 3.11+ (tomllib).
set -euo pipefail

if [ "$#" -ne 0 ]; then
    echo "usage: $0 (run from the repo root)" >&2
    exit 2
fi

exec python3 - <<'PY'
from pathlib import Path
import re
import sys

if sys.version_info < (3, 11):
    sys.exit("check-version-sync requires Python 3.11 or newer")
import tomllib

CRATE = "gmcrypto-core"
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
DOCS = (
    "README.md", "README.zh-CN.md",
    "docs/using-gmcrypto-core.md", "docs/using-gmcrypto-core.zh-CN.md",
    "AGENTS.md", "CLAUDE.md",
)


def read_toml(name):
    try:
        with open(name, "rb") as source:
            return tomllib.load(source)
    except tomllib.TOMLDecodeError as exc:
        # Duplicate table errors can include a private source URL in the key.
        location = re.search(r" \(at (?:line \d+, column \d+|end of document)\)$", str(exc))
        sys.exit(f"{name}: invalid TOML{location[0] if location else ''}")


def version(spec):
    # Both the simple string and feature-bearing inline table forms occur.
    return spec.get("version") if isinstance(spec, dict) else spec


def replacement_name(package_id):
    # A source-qualified ID can end in #name@version or /name#version.
    source, _, package = package_id.rpartition("#")
    if source and re.match(r"\d+\.", package):
        return source.partition("?")[0].rstrip("/").rsplit("/", 1)[-1]
    return re.split(r"[:@\s]", package, maxsplit=1)[0]


def check_doc(name, pin):
    # The demo uses one-line TOML assignments, either on their own line
    # or inside a Markdown code span. Plain release history is out of scope.
    found = False
    for number, line in enumerate(Path(name).read_text(encoding="utf-8").splitlines(), 1):
        for match in re.finditer(r"(?:^|`)[ \t]*(gmcrypto-core\s*=[^`]*)", line):
            found = True
            try:
                actual = version(tomllib.loads(match[1])[CRATE])
            except tomllib.TOMLDecodeError as exc:
                yield f"{name}:{number}: invalid {CRATE} declaration ({exc})"
                continue
            if actual != pin:
                yield f"{name}:{number}: expected {CRATE} {pin}, found {actual!r}"
    if not found:
        yield f"{name}: missing {CRATE} declaration (expected {pin})"


def check():
    manifest = read_toml("Cargo.toml")
    spec = manifest.get("dependencies", {}).get(CRATE)
    # Report keys only. Source URLs can contain credentials.
    if isinstance(spec, dict):
        for key in ("path", "git", "registry-index", "workspace"):
            if key in spec:
                yield f"Cargo.toml: {CRATE} must come directly from crates.io ({key} is not allowed)"
        if spec.get("registry", "crates-io") != "crates-io":
            yield f"Cargo.toml: {CRATE} registry must be crates-io"
        if spec.get("package", CRATE) != CRATE:
            yield f"Cargo.toml: {CRATE} cannot refer to another package"

    # A root override can redirect a valid pin before Cargo updates the lockfile.
    for patches in manifest.get("patch", {}).values():
        for alias, patch in patches.items():
            name = patch.get("package", alias) if isinstance(patch, dict) else alias
            if name == CRATE:
                yield f"Cargo.toml: [patch] must not override {CRATE}"
    if any(replacement_name(key) == CRATE for key in manifest.get("replace", {})):
        yield f"Cargo.toml: [replace] must not override {CRATE}"

    pin = version(spec)
    if not isinstance(pin, str) or not re.fullmatch(r"=[0-9]+\.[0-9]+\.[0-9]+", pin):
        yield f"Cargo.toml: expected exact {CRATE} =X.Y.Z, found {pin!r}"
        return

    lock = read_toml("Cargo.lock")
    packages = [p for p in lock.get("package", []) if p.get("name") == CRATE]
    locked = [p.get("version") for p in packages]
    if locked != [pin[1:]]:
        yield f"Cargo.lock: expected one {CRATE} {pin[1:]}, found {locked!r}"
    elif packages[0].get("source") != CRATES_IO_SOURCE:
        reason = "missing" if "source" not in packages[0] else "unexpected"
        yield f"Cargo.lock: {reason} source for {CRATE} {pin[1:]}, expected crates.io"

    for name in DOCS:
        yield from check_doc(name, pin)


try:
    errors = list(check())
except OSError as exc:
    sys.exit(f"Cannot check {CRATE}: {exc}")
if errors:
    sys.exit("\n".join(errors))
print(f"OK: {CRATE} pin matches Cargo.lock and all {len(DOCS)} documents")
PY
