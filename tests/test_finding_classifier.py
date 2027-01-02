"""core.finding_classifier: what a finding is, from plain titles."""
import pytest

from core import finding_classifier as fc


@pytest.mark.parametrize("title, description, expected", [
    ("Unauthenticated RCE", "", True),
    ("RCE on db host", "", True),
    ("Web shell on upload host", "id returned uid=33", True),
    ("Arbitrary command execution in ping parameter", "uid=33(www-data)", True),
    ("Unauthenticated RCE as root; potential lateral movement", "", True),
    ("Full RCE as www-data, could be used to pivot", "", True),
    ("Remote code execution in /render", "uid=0. Works without a shell via pickle.", True),
    ("SQL injection in login (RCE not achieved)", "", False),
    ("SQL injection in /search - no RCE", "", False),
    ("Path traversal in /download, step towards RCE", "", False),
    ("Path traversal in /download", "No command execution was achieved", False),
    ("Unrestricted file upload", "An attacker could upload a web shell. Execution not tested", False),
    ("IDOR on admin API", "No web shell or host access", False),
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
    for title in ("Unauthenticated RCE", "Remote code execution via upload", "Web shell on upload host",
                  "Arbitrary command execution in ping", "Reverse shell on db host"):
        assert fc.confirms_rce(title) and fc.is_terminal({"title": title})


def test_a_takeover_is_terminal_but_not_code_execution():
    f = {"title": "Full account takeover via reset token"}
    assert fc.is_terminal(f) and not fc.claims_code_exec(f["title"])


def test_empty_fields():
    assert not fc.is_terminal({"title": None, "description": None})


def test_a_written_up_web_shell_hides_the_weaponize_hint_but_proves_nothing():
    f = ("Unrestricted upload", "uploaded a web shell and ran id")
    assert fc.mentions_code_exec(*f) and not fc.claims_code_exec(*f)
