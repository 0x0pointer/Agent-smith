"""Keyword sets for the environment gates (container, cloud, internal network, auth) and for notes.

What a FINDING is (RCE, foothold, speculative, benign, ...) is answered by ``core.finding_classifier``.
Severity-scoring vocabulary lives in ``core.adjunction.rubric``; it answers a different question.
"""

# Keywords indicating a container/K8s execution context — triggers the container-escape
# gate. Includes plain-DOCKER markers (not just K8s): a confirmed RCE inside any
# container warrants an escape assessment, and run_2's postgres-container RCE never
# fired this because it only matched kube/serviceaccount tokens.
K8S_KEYWORDS = (
    "kubernetes", "kubepods", "/.dockerenv", "dockerenv",
    "sa token", "serviceaccount", "k8s", "containerd", "cri-o",
    "docker container", "docker.sock", "docker socket", "container escape",
    "inside a container", "in-container", "container runtime", "/proc/1/",
)

# Keywords in notes that indicate cloud metadata access — triggers cloud gate.
CLOUD_KEYWORDS = (
    "metadata service", "imds", "cloud metadata",
    "iam role", "instance profile", "link-local metadata",
)
# Cloud metadata IPs checked separately to avoid hardcoded-IP linting rules.
CLOUD_METADATA_PREFIX = "169.254."

# Keywords in notes that indicate internal network discovery — triggers network gate.
# Deliberately broad: agents write notes in many styles ("172.18.0.0/24", "host at 10.",
# "docker network", "reachable from DB container", etc.) — all should fire the gate.
INTERNAL_NET_KEYWORDS = (
    # Explicit phrasing
    "internal subnet", "internal network", "non-public subnet",
    "live hosts on 10.", "live hosts on 172.", "live hosts on 192.168.",
    # Natural phrasing agents actually write
    "docker network", "container network", "host at 10.", "host at 172.",
    "hosts at 10.", "hosts at 172.", "hosts at 192.168.",
    "reachable from", "pivot", "10.0.", "10.1.", "10.2.", "10.10.",
    "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "192.168.", "subnet /24", "subnet /16",
)

# Keywords that indicate auth services — triggers credential-audit gate.
AUTH_KEYWORDS = (
    "ssh", "ftp", "smb", "rdp", "vnc", "telnet",
    "login form", "basic auth", "admin panel", "management console",
    "mysql", "postgres", "mssql", "mongodb", "redis", "ldap",
)

# Dead-end / blocked-on-a-missing-primitive phrasing in a NOTE. When the agent types
# one of these ("blocked, no LFI", "PIN un-derivable") it is declaring a chain step
# blocked on a capability it lacks — the exact moment to check whether ANOTHER confirmed
# finding already PROVIDES that capability (compositional-chaining bridge). Deliberately
# blocker-shaped so ordinary progress notes don't trip it; the bridge push is additionally
# gated on a real graph-matched provider existing, so a stray phrase yields nothing.
BLOCKED_MARKERS = (
    "blocked on", "blocked by lack", "no lfi", "no file-read", "no file read",
    "cannot read", "could not read", "unable to read", "need file-read", "need a file-read",
    "requires file read", "pin un-derivable", "pin cannot be derived", "un-derivable",
    "no read primitive", "lack of file-read", "lack of a file-read", "dead-end", "dead end",
    "cannot forge", "without the signing key", "requires internal reach", "no way to reach",
)

# Stronger auth-weakness signal so credential-audit fires on a real weakness,
# not on the mere mention of an auth service in passing.
AUTH_WEAKNESS_KEYWORDS = (
    "bypass", "weak", "default cred", "default password", "brute", "guessable",
    "credential", "password leak", "token leak", "exposed", "reuse",
    "predictable", "no lockout", "no rate limit", "enumerat",
)
