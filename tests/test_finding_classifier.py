"""core.finding_classifier: what a finding is, from plain titles."""
import pytest

from core import finding_classifier as fc


@pytest.mark.parametrize("title, description, expected", [
    ("Unauthenticated RCE", "", True),
    ("RCE on db host", "", True),
    ("File upload", "uploaded a web shell and ran id", True),
    ("Open resource listing", "the source is public", False),
    ("SQL injection in /login", "could lead to RCE", False),          # a hope, not a claim
    ("RCE-equivalent admin takeover", "", False),
    ("RCE blocked on upload", "", False),
    ("Potential RCE in parser", "", False),
    ("RCE in parser", "not exploitable here", False),
])
def test_claims_code_exec(title, description, expected):
    assert fc.claims_code_exec(title, description) is expected
    assert fc.is_terminal({"title": title, "description": description}) is expected


@pytest.mark.parametrize("title, expected", [
    ("Unauthenticated RCE", True),
    ("Command injection in ping", True),
    ("Exposed source map resource", False),
    ("Appears to support SSTI", False),
    ("Shell-equivalent command injection", False),
])
def test_confirms_rce(title, expected):
    assert fc.confirms_rce(title) is expected


def test_what_opens_the_rce_gate_by_name_also_counts_as_reached():
    for title in ("Unauthenticated RCE", "Remote code execution via upload"):
        assert fc.confirms_rce(title) and fc.is_terminal({"title": title})


def test_a_takeover_is_terminal_but_not_code_execution():
    f = {"title": "Full account takeover via reset token"}
    assert fc.is_terminal(f) and not fc.claims_code_exec(f["title"])


def test_empty_fields():
    assert not fc.is_terminal({"title": None, "description": None})
