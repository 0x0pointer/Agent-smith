"""`session(action='start')` — target is OPTIONAL for a codebase-only scan.

A white-box source review has no live target, so start() accepts either a live
``target``, a ``codebase`` path, or both (grey-box). When only a codebase is given
it becomes the effective target and the run is classified white-box; with neither,
start is refused with guidance instead of launching an empty-target web scan.
"""
import os

import pytest

import core.session as scan_session
from mcp_server.session_tools.start import (
    _do_start,
    _resolve_start_target,
    _pin_codebase,
    _no_target_response,
    _start_next_steps,
)


@pytest.fixture(autouse=True)
def clean_codebase_env():
    """PENTEST_TARGET_PATH is process-global and _do_start mutates it directly
    (not via monkeypatch), so snapshot + restore it around every test to keep the
    codebase-pin side effect from leaking across tests."""
    saved = os.environ.get("PENTEST_TARGET_PATH")
    os.environ.pop("PENTEST_TARGET_PATH", None)
    yield
    if saved is None:
        os.environ.pop("PENTEST_TARGET_PATH", None)
    else:
        os.environ["PENTEST_TARGET_PATH"] = saved


# ── pure resolver ───────────────────────────────────────────────────────────────

def test_resolve_target_only():
    target, codebase = _resolve_start_target({"target": "https://app.test"})
    assert target == "https://app.test"
    assert codebase == ""


def test_resolve_codebase_becomes_effective_target(tmp_path):
    target, codebase = _resolve_start_target({"codebase": str(tmp_path)})
    assert codebase == os.path.abspath(str(tmp_path))
    assert target == codebase  # no live target → codebase is the effective target


@pytest.mark.parametrize("key", ["codebase", "codebase_path", "path"])
def test_resolve_codebase_aliases(tmp_path, key):
    _, codebase = _resolve_start_target({key: str(tmp_path)})
    assert codebase == os.path.abspath(str(tmp_path))


def test_resolve_target_plus_codebase_greybox(tmp_path):
    target, codebase = _resolve_start_target(
        {"target": "https://app.test", "codebase": str(tmp_path)}
    )
    assert target == "https://app.test"        # live target preserved
    assert codebase == os.path.abspath(str(tmp_path))


def test_resolve_falls_back_to_pinned_env(tmp_path):
    os.environ["PENTEST_TARGET_PATH"] = str(tmp_path)
    target, codebase = _resolve_start_target({})
    assert codebase == os.path.abspath(str(tmp_path))
    assert target == codebase


def test_resolve_empty_when_nothing_given():
    assert _resolve_start_target({}) == ("", "")


# ── _pin_codebase ────────────────────────────────────────────────────────────────

def test_pin_codebase_sets_env(tmp_path):
    assert _pin_codebase(str(tmp_path)) is None
    assert os.environ["PENTEST_TARGET_PATH"] == str(tmp_path)


def test_pin_codebase_rejects_non_directory(tmp_path):
    bogus = str(tmp_path / "nope")
    err = _pin_codebase(bogus)
    assert err and "not a directory" in err
    assert "PENTEST_TARGET_PATH" not in os.environ


# ── _do_start integration ────────────────────────────────────────────────────────

def test_start_codebase_only_no_target(coverage_file, tmp_path):
    result = _do_start({"codebase": str(tmp_path), "depth": "recon"})
    assert "Scan started" in result
    assert "kind=codebase" in result
    # Boots the static analysers, not a web/port sweep.
    assert "scan(tool='semgrep'" in result
    assert "scan(tool='naabu'" not in result
    # Codebase pinned + used as the effective target.
    assert os.environ["PENTEST_TARGET_PATH"] == os.path.abspath(str(tmp_path))
    assert (scan_session.get() or {}).get("target") == os.path.abspath(str(tmp_path))
    assert (scan_session.get() or {}).get("classifier", {}).get("kind") == "codebase"


def test_start_refused_with_no_target_and_no_codebase(coverage_file):
    result = _do_start({"depth": "recon"})
    assert "REFUSED" in result
    assert "target or a codebase" in result
    # Nothing was started.
    assert scan_session.get() is None


def test_start_refused_when_codebase_not_a_directory(coverage_file, tmp_path):
    result = _do_start({"codebase": str(tmp_path / "missing"), "depth": "recon"})
    assert "REFUSED" in result and "not a directory" in result
    assert scan_session.get() is None


def test_start_greybox_target_plus_codebase(coverage_file, tmp_path):
    result = _do_start({"target": "https://app.test", "codebase": str(tmp_path)})
    assert "Scan started" in result
    # Live target drives the run; codebase is pinned for white-box tooling.
    assert (scan_session.get() or {}).get("target") == "https://app.test"
    assert os.environ["PENTEST_TARGET_PATH"] == str(tmp_path)


def test_start_bare_codebase_path_as_target_autopins(coverage_file, tmp_path):
    # A real directory passed as the target classifies as codebase and self-pins.
    result = _do_start({"target": str(tmp_path), "depth": "recon"})
    assert "kind=codebase" in result
    assert os.environ["PENTEST_TARGET_PATH"] == os.path.abspath(str(tmp_path))


# ── _start_next_steps ─────────────────────────────────────────────────────────────

def test_next_steps_codebase_is_static_analysis():
    steps = "\n".join(_start_next_steps({"kind": "codebase"}, "/repo"))
    assert "semgrep" in steps and "trufflehog" in steps
    assert "naabu" not in steps and "nuclei" not in steps


def test_next_steps_web_is_recon_sweep():
    steps = "\n".join(_start_next_steps({"kind": "web"}, "https://app.test"))
    assert "naabu" in steps and "spider" in steps and "nuclei" in steps
