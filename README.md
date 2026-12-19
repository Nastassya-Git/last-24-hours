# The Last 24 Hours

![tests](https://github.com/Nastassya-Git/last-24-hours/actions/workflows/tests.yml/badge.svg)

> Every log is invented. Nothing real is investigated and nothing runs.

A server was broken into. The evidence is scattered across four different log files, and none of them tells the whole story alone. This project pulls them onto one timeline, flags the attacker's actions, and rebuilds the break-in minute by minute.

## What the investigation found

By combining four logs, the full attack appears in order:

| Time | What happened |
|---|---|
| 13:58 | An outside address scans the site for weak spots |
| 14:03 | It guesses the SSH password (several fails, then one success) |
| 14:10 | It uploads a web shell |
| 14:17 | It downloads a tool to the server |
| 14:18 | It creates a hidden admin user |
| 14:21 | It deletes the backups |
| 14:22 | It clears the command history to hide its tracks |

**18 of 29 events** were flagged as part of the attack.

![The attack timeline](images/attack-timeline.png)

## The evidence

| File | What it records |
|---|---|
| `auth.log` | SSH logins |
| `access.log` | Web requests |
| `bash_history` | Commands typed on the server |
| `file_events.csv` | Files created, changed or deleted |

## The tool

`timeline.py` has a small reader for each log format. It turns every event into the same shape, sorts them onto one timeline, and flags anything tied to the attacker's address or a known-bad action.

## The key lesson

The attacker ran `history -c` to erase their commands, but the attack was still fully visible. The same actions were recorded in other logs the attacker did not clean. This is why investigators cross-reference several sources instead of trusting one.

## Run it

```
pip install -r requirements.txt
python make_evidence.py
python timeline.py
python timeline.py --attack
python -m pytest
```

## What I learned

- One log is not enough, because each one only shows part of the story. The full picture appears only when you combine them.
- You cannot trust that an attacker erased their tracks, because the same action is usually recorded in several logs. They would have to clean every one, which is very hard.

Full details are in [REPORT.md](REPORT.md).
