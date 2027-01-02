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
    ("Remote code execution (not achieved)", "", False),
    ("RCE without authentication in /run", "", True),
    ("SQL injection in /q", "No remote code execution was possible", False),
    ("SQL injection in /q", "Attempted remote code execution failed", False),
    ("SQL injection in /q", "This could lead to remote code execution", False),
    ("SQL injection in /q", "Did not result in code execution", False),
    ("SQL injection in /q", "Could be chained. Remote code execution confirmed as postgres", True),
    ("SQL injection in /q", "Input is not validated which results in remote code execution as root", True),
    ("SQL injection in /q", "No authentication needed for remote code execution", True),
    ("SSRF in /fetch", "no container escape was found", False),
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
    ("SQL injection (RCE not achieved)", False),
    ("File read, may escalate to RCE", False),
    ("Remote code execution was not possible on /upload", False),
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


def test_the_attack_graph_asks_the_classifier_what_is_code_execution():
    from core.graph.primitives import CODE_EXEC, classify_provides
    assert CODE_EXEC in classify_provides("Remote code execution in /render")
    assert CODE_EXEC in classify_provides("Web shell on upload host")
    assert CODE_EXEC not in classify_provides("SQL injection (RCE not achieved)")
    assert CODE_EXEC not in classify_provides("Exposed resource", "could lead to remote code execution")


@pytest.mark.parametrize("title, description, opens", [
    ("Stored XSS in comments", "Stored payloads also included command injection payloads (;id)", False),
    ("Command injection in ping not possible", "", False),
    ("RCE via upload", "uid=0 returned. Potential lateral movement to the database host.", True),
    ("RCE via upload", "Output is not confirmed yet", False),
    ("SSTI in username", "The field appears to support SSTI", False),
    ("Command injection in ping", "uid=33(www-data) returned", True)])
def test_what_opens_the_post_exploit_gate(title, description, opens):
    assert fc.confirms_rce(title, description) is opens


@pytest.mark.parametrize("title, description, primitive", [
    ("File read in /x (RCE not achieved)", "", False), ("Possible RCE in x", "", False),
    ("IDOR on invoices", "Tested sqli, clean", False), ("Stored XSS", "payloads like ;id command injection", False),
    ("SQL injection in id", "union select works", True), ("SSRF in fetch", "Led to remote code execution as root", True)])
def test_what_contradicts_a_dismissal(title, description, primitive):
    assert fc.is_code_exec_primitive(title, description) is primitive


@pytest.mark.parametrize("title, description", [
    ("Command injection (requires login) in /ping", "id returned uid=33"), ("RCE (needs admin login) in plugin editor", "uid=33"),
    ("RCE requires low-privileged login", "uid=33"), ("RCE, needs user interaction", "uid=33"),
    ("Sensitive data exposure via debug page", "The page also allows command injection in cmd, uid=33 returned")])
def test_a_precondition_or_a_second_class_does_not_hide_an_rce(title, description):
    assert fc.confirms_rce(title, description) and fc.is_code_exec_primitive(title, description)


@pytest.mark.parametrize("title, description", [
    ("SQL injection (possible RCE)", ""), ("SQL injection, needs a valid session", ""),
    ("IDOR leading to data theft", "Also confirmed SQL injection in the id parameter")])
def test_a_confirmed_injection_stays_a_primitive(title, description):
    assert fc.is_code_exec_primitive(title, description)


def test_what_opens_the_gate_also_discharges_it():
    f = {"title": "Insecure deserialization in cookie", "description": "RCE confirmed, uid=0"}
    assert fc.confirms_rce(f["title"], f["description"]) and fc.is_terminal(f)
    assert not fc.is_terminal({"title": "Path traversal", "description": "RCE was not achieved"})
