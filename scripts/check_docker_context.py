#!/usr/bin/env python3
"""Fail when the Docker build context is missing files the crate needs at compile time.

v3.14.x shipped broken because `build.rs` and `agent-skills/` power an
`env!("OUT_DIR")` include but were never COPY'd into the image: the builder
stage died with `environment variable OUT_DIR not defined`, and nothing in
CI caught it because the docker job only runs on pull requests. This guard
runs on every push: it collects every repo-relative path the build reads at
compile time and requires a matching COPY in the Dockerfile.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / "Dockerfile"

# A `build.rs` is an implicit compile input even when Cargo.toml has no
# explicit `build = ` key, because `include!(concat!(env!("OUT_DIR"), ...))`
# resolves only if the script ran.
BUILD_SCRIPT = ROOT / "build.rs"


def copy_sources(dockerfile: Path) -> set[str]:
    """Top-level context paths used as COPY sources (stage-crossing --from ignored)."""
    text = dockerfile.read_text(encoding="utf-8")
    sources: set[str] = set()
    for match in re.finditer(r"(?m)^COPY\s+(.+)$", text):
        args = [a for a in match.group(1).split() if not a.startswith("--")]
        if len(args) < 2:
            continue
        for src in args[:-1]:  # last token is the destination
            sources.add(src.rstrip("/"))
    return sources


def test_module_ranges(text: str) -> list[tuple[int, int]]:
    """Character spans of `#[cfg(test)]` modules, which `cargo build` never compiles."""
    ranges: list[tuple[int, int]] = []
    for match in re.finditer(r"#\[cfg\(test\)\]", text):
        brace = text.find("{", match.end())
        if brace == -1:
            continue
        depth = 0
        for idx in range(brace, len(text)):
            if text[idx] == "{":
                depth += 1
            elif text[idx] == "}":
                depth -= 1
                if depth == 0:
                    ranges.append((match.start(), idx))
                    break
    return ranges


def compile_inputs() -> set[str]:
    """Repo-relative roots the crate reads at compile time (build.rs + include_str!)."""
    required: set[str] = set()
    if BUILD_SCRIPT.exists():
        required.add(BUILD_SCRIPT.name)
        for lit in re.findall(r'Path::new\("([^"]+)"\)', BUILD_SCRIPT.read_text(encoding="utf-8")):
            parts = Path(lit).parts
            if parts:
                required.add(parts[0])
    for rs in (ROOT / "src").rglob("*.rs"):
        # Test modules are not compiled by the image build (`cargo build --release`),
        # so their fixtures (often under tests/) legitimately stay out of the image.
        if rs.name == "tests.rs" or "tests" in rs.relative_to(ROOT / "src").parts:
            continue
        text = rs.read_text(encoding="utf-8", errors="ignore")
        spans = test_module_ranges(text)
        for match in re.finditer(r'include_str!\("(\.\./[^"]+)"\)', text):
            if any(start <= match.start() <= end for start, end in spans):
                continue
            parts = [p for p in Path(match.group(1)).parts if p != ".."]
            if parts:
                required.add(parts[0])
    return {p for p in required if (ROOT / p).exists()}


def main() -> int:
    if not DOCKERFILE.exists():
        print("error: Dockerfile not found", file=sys.stderr)
        return 1
    copied = copy_sources(DOCKERFILE)
    missing = sorted(p for p in compile_inputs() if p not in copied)
    if missing:
        print(
            "error: the Docker build context is missing compile-time inputs:\n  "
            + "\n  ".join(missing)
            + "\nAdd a COPY for each, or the image build fails with the crate's own error.",
            file=sys.stderr,
        )
        return 1
    print("OK: every compile-time input is present in the Docker build context.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
