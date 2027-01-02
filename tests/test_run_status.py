"""The status vocabulary, and its copies that can't import it."""
import re
from pathlib import Path

from core import run_status as rs


def test_old_spellings_are_understood():
    assert [rs.normalize(s) for s in ("Completed", "cancelled", "stopped", "running", None)] == [
        "complete", "failed", "stopped", "running", ""]


def test_the_dashboard_uses_the_same_lists():
    js = (Path(__file__).resolve().parent.parent / "dashboard/js/common.js").read_text(encoding="utf-8")
    for name, expected in (("SCAN_ENDED", rs.ENDED), ("SCAN_ACTIVE", rs.ACTIVE)):
        listed = re.search(rf"const {name} = \[(.*?)\];", js).group(1)
        assert set(re.findall(r"'(\w+)'", listed)) == expected
