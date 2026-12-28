"""The shared ``fine-print/*`` tables from fancy-conformance.

PHP fine-print runs every row of all three suites. This port is a reader, and
the suites pin the writer, so today only the rows about reading UTF-8 apply
here. The rest are PRINTED as skipped, with the reason, on every run: a row that
is not asserted must not look like one that is.

The skips live here and not in the fixtures, so the commit that ports a function
is the commit that starts running its rows. ``NOT_PORTED`` losing an entry and
``PORTED`` gaining one is the whole change.
"""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any, Callable

import fancy_conformance as loader
import pytest

import fine_print as fp
from fine_print import _php

#: Moved deliberately, together with the checkout ref in .github/workflows/ci.yml.
PINNED_SUITE_VERSION = "0.72.0"

SEMANTICS = "fine-print/php-semantics"

#: Functions this package implements, by the suite's name for them.
PORTED: dict[str, Callable[[dict[str, Any]], Any]] = {
    "validUtf8": lambda i: base64.b64encode(
        _php.scrub(base64.b64decode(i["bytesBase64"])).encode("utf-8")
    ).decode("ascii"),
}

_WRITER = "part of the PDF writer, and this package is a reader: there is no writer to run"
NOT_PORTED = dict.fromkeys(("num", "rgb", "rgbMany", "numberFormat", "text", "name", "winAnsi"), _WRITER)
SKIPPED_SUITES = {"fine-print/writer-bytes": _WRITER, "fine-print/writer-model": _WRITER}


def test_the_pinned_fixture_version_is_the_one_on_disk() -> None:
    assert loader.version() == PINNED_SUITE_VERSION, (
        f"fancy-conformance is at {loader.version()}, this port pins {PINNED_SUITE_VERSION}. "
        "Re-run the suites and move the pin deliberately."
    )


def test_ci_checks_out_the_fixture_tag_this_suite_pins() -> None:
    ci = (Path(__file__).parents[1] / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    refs = re.findall(r"repository: Particle-Academy/fancy-conformance\s+ref: (\S+)", ci)
    assert refs == [f"v{PINNED_SUITE_VERSION}"]


def test_every_fine_print_suite_is_accounted_for() -> None:
    shipped = {s for s in loader.list_suites() if s.startswith("fine-print/")}
    assert shipped == {SEMANTICS, *SKIPPED_SUITES}


def test_matches_the_shared_semantics_rows_that_apply(capsys: pytest.CaptureFixture[str]) -> None:
    rows = loader.cases(SEMANTICS)
    # A function that is neither ported nor listed as missing would run nothing.
    assert {c["fn"] for c in rows} == {*PORTED, *NOT_PORTED}

    summary = loader.run_table(
        SEMANTICS, lambda c: PORTED[c["fn"]](c["input"]) if c["fn"] in PORTED else None
    )
    results = {r["id"]: r for r in summary["results"]}
    ran = [results[c["id"]] for c in rows if c["fn"] in PORTED]
    failed = [r for r in ran if r["status"] != "pass"]
    skipped = [c for c in rows if c["fn"] in NOT_PORTED]

    # Past pytest's capture: a print in a passing test never reaches the CI log.
    with capsys.disabled():
        print()
        print(f"{SEMANTICS} [python] -- fancy-conformance {loader.version()}, fancy-fine-print {fp.version()['version']}")
        print(f"  {len(ran) - len(failed)} passed, {len(failed)} failed, {len(skipped)} skipped")
        for r in failed:
            print(f"  FAIL {r}")
        for c in skipped:
            print(f"  SKIP {c['id']} ({c['fn']}) -- {NOT_PORTED[c['fn']]}")
        for suite, reason in SKIPPED_SUITES.items():
            print(f"  SKIP {suite}, all {len(loader.cases(suite))} rows -- {reason}")

    assert failed == []
    assert (len(ran), len(skipped)) == (6, 84)
