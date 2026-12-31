"""Shared test-fixture tree scope for the provided-data lanes.

Dogfood (2026-12-31): pointing SAST / privacy / supply-chain at a real
repo flooded the headline with planted detector fixtures under
``tests/``, ``fixtures/`` and ``benchmarks/`` (192 of 205 WebRipper
SAST+supply findings, including both CRITICALs).  Those trees are
excluded by default when a lane walks a directory; findings from them
only appear with the explicit opt-in (``--include-test-fixtures`` /
``include_test_fixtures=True``), tagged ``metadata["fixture"] = True``
and counted separately from the headline.

Scope is *relative*: classification looks at the path segments below
the walked root (or the keys of an in-memory file map).  Explicitly
pointing a lane at a fixture tree itself, or naming a single file, is
itself the opt-in -- its relative path carries no fixture segment.
"""

from __future__ import annotations

from typing import List

FIXTURE_DIR_NAMES = frozenset({
    "tests", "test", "__tests__", "fixtures", "fixture",
    "benchmarks", "benchmark", "testdata", "test_data", "test-data",
})


def path_segments(path: str) -> List[str]:
    return [p for p in str(path or "").replace("\\", "/").split("/")
            if p not in ("", ".")]


def is_fixture_path(path: str) -> bool:
    """True when a *relative* path lives under a test/fixture tree."""
    segments = path_segments(path)
    if not segments:
        return False
    # The final segment is the file name when it carries an extension;
    # a directory literally named e.g. "tests" still counts.
    dirs = segments[:-1] if "." in segments[-1] else segments
    return any(seg.lower() in FIXTURE_DIR_NAMES for seg in dirs)


def is_fixture_dir_name(name: str) -> bool:
    return str(name or "").lower() in FIXTURE_DIR_NAMES


_TEST_FILENAME_SUFFIXES = (
    "_test.go", "_test.py", "_spec.rb", "_test.rb",
    ".test.js", ".test.jsx", ".test.ts", ".test.tsx",
    ".test.mjs", ".test.cjs", ".spec.js", ".spec.ts",
)


def is_test_filename(name: str) -> bool:
    """True for conventional test *file* names outside test dirs.

    Dogfood (Wave 15, gin module zip): Go tests live beside the
    code as ``*_test.go`` (never compiled into the artifact), so
    directory-only fixture scope let 3 test-only
    InsecureSkipVerify uses headline as MEDIUM TLS findings.
    """
    base = str(name or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base == "conftest.py":
        return True
    if base.startswith("test_") and base.endswith(".py"):
        return True
    return base.endswith(_TEST_FILENAME_SUFFIXES)
