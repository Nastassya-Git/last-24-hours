"""Tests the forensic timeline tool against the sample evidence."""
from datetime import datetime

from timeline import build


def test_events_are_in_time_order():
    rows = build()
    times = [when for when, *_ in rows]
    assert times == sorted(times)


def test_all_four_sources_appear():
    sources = {source for _, source, _, _ in build()}
    assert sources == {"auth", "web", "shell", "file"}


def test_attack_events_are_flagged():
    flagged_text = [text for _, _, text, bad in build() if bad]
    joined = " ".join(flagged_text)
    assert "shell.php" in joined          # the web shell
    assert "useradd" in joined            # the new user
    assert "/var/backups/" in joined      # the deleted backups


def test_normal_admin_activity_is_not_flagged():
    for _, _, text, bad in build():
        if "10.0.0.5" in text or "q3.pdf" in text:
            assert not bad


def test_cleared_history_still_recovered():
    """history -c was run, but the command is still on the timeline."""
    assert any("history -c" in text for _, _, text, _ in build())
