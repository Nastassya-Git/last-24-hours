"""Reads every evidence file, puts all events on one timeline, and flags the attack.

It does NOT run anything. It only reads the sample files in evidence/.

Usage: python timeline.py           (full timeline)
       python timeline.py --attack  (only the flagged events)
"""
import csv
import re
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

HERE = Path(__file__).parent
EV = HERE / "evidence"
TZ = timezone(timedelta(hours=4))           # the server's time zone (+04:00)
ATTACKER = "203.0.113.66"
MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
          "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

# Clues that an event is part of the attack.
BAD_COMMANDS = ("wget", "useradd", "usermod", "rm -rf", "history -c")


def read_auth():
    """SSH logins from auth.log."""
    events = []
    for line in (EV / "auth.log").read_text(encoding="utf-8").splitlines():
        m = re.match(r"(\w{3})\s+(\d+) (\d{2}):(\d{2}):(\d{2}) \S+ sshd.*?: (\w+) password for (\S+) from (\S+)", line)
        if not m:
            continue
        mon, day, hh, mm, ss, result, user, ip = m.groups()
        when = datetime(2026, MONTHS[mon], int(day), int(hh), int(mm), int(ss), tzinfo=TZ)
        events.append((when, "auth", f"SSH {result.lower()} login for {user} from {ip}", ip))
    return events


def read_access():
    """Web requests from access.log."""
    events = []
    for line in (EV / "access.log").read_text(encoding="utf-8").splitlines():
        m = re.match(r"(\S+) .*?\[([^\]]+)\] \"([^\"]+)\" (\d+)", line)
        if not m:
            continue
        ip, stamp, request, status = m.groups()
        when = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
        events.append((when, "web", f"{request} -> {status} from {ip}", ip))
    return events


def read_bash():
    """Commands from bash_history (each command has an epoch timestamp above it)."""
    events = []
    lines = (EV / "bash_history").read_text(encoding="utf-8").splitlines()
    when = None
    for line in lines:
        if line.startswith("#") and line[1:].isdigit():
            when = datetime.fromtimestamp(int(line[1:]), TZ)
        elif when is not None and line.strip():
            events.append((when, "shell", f"command: {line.strip()}", None))
            when = None
    return events


def read_files():
    """File changes from file_events.csv."""
    events = []
    with open(EV / "file_events.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            when = datetime.fromisoformat(row["timestamp"])
            events.append((when, "file", f"file {row['action']}: {row['path']}", None))
    return events


def is_suspicious(source, text, ip):
    if ip == ATTACKER:
        return True
    if source == "shell" and any(bad in text for bad in BAD_COMMANDS):
        return True
    if "shell.php" in text or "/var/backups/" in text:
        return True
    return False


def build():
    events = read_auth() + read_access() + read_bash() + read_files()
    rows = []
    for when, source, text, ip in sorted(events, key=lambda e: e[0]):
        rows.append((when, source, text, is_suspicious(source, text, ip)))
    return rows


if __name__ == "__main__":
    only_attack = "--attack" in sys.argv
    rows = build()
    print(f"\n{'ATTACK TIMELINE' if only_attack else 'FULL TIMELINE'} (server time +04:00)\n")
    for when, source, text, bad in rows:
        if only_attack and not bad:
            continue
        mark = "[!]" if bad else "   "
        print(f"  {mark} {when:%Y-%m-%d %H:%M:%S}  {source:5}  {text}")
    flagged = sum(1 for *_, bad in rows if bad)
    print(f"\n{flagged} of {len(rows)} events flagged as part of the attack\n")
