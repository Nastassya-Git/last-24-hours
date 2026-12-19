# Incident Report: The Last 24 Hours

**Date:** 19 December 2026
**Investigated by:** Nastassya-Git

## 1. Summary
On 3 November 2026, an outside address broke into the web server web01. Over about 20 minutes it scanned the site, guessed the SSH password, uploaded a web shell, created a hidden admin user, downloaded a tool and deleted the backups, then tried to hide by clearing the command history. The full attack was rebuilt from four separate logs.

## 2. Scope
Four sample log files from one server, analysed on my own computer. No real system was involved and nothing was executed.

## 3. What happened, in order
All times are server time (+04:00) on 3 November 2026.

| Time | Source | Event |
|---|---|---|
| 13:58 | web | Outside address 203.0.113.66 scans /admin, /.env, /wp-login |
| 14:03 | auth | Four failed SSH logins, then one success as admin, from 203.0.113.66 |
| 14:10 | web + file | POST to /upload.php, and shell.php appears in /var/www/uploads |
| 14:12 | web | The web shell is run (?cmd=id) |
| 14:17 | shell | Downloads a tool with wget to /tmp/tool.sh |
| 14:18 | shell | Creates a new user support2 and adds it to the sudo group |
| 14:21 | shell + file | Deletes /var/backups/ |
| 14:22 | shell | Runs history -c to clear the command history |

## 4. Indicators of compromise (IoCs)
- Outside address: 203.0.113.66
- Web shell: /var/www/uploads/shell.php
- Hidden account: support2
- Dropped file: /tmp/tool.sh

## 5. Impact
The attacker gained full control of the server, created a way back in through the hidden admin user, and destroyed the backups, which would make recovery harder.

## 6. How they got in
The SSH password was weak enough to guess, and the site allowed a file to be uploaded and then run as a web shell.

## 7. Recommendations
- Remove the web shell, the support2 account and /tmp/tool.sh.
- Force a password reset and require stronger passwords, ideally with multi-factor login.
- Stop uploaded files from being run, and limit which addresses can reach SSH.
- Keep backups somewhere the server itself cannot delete.

## 8. The cleared history
The attacker ran history -c, but the attack was still fully visible, because the same actions were recorded in other logs they did not clean: the web logs, the file-change records and the login log. history -c clears only the shell's own history. To truly hide, an attacker would have to clean every source, which is very hard, so investigators cross-reference several logs instead of trusting one.

## 9. Limitations
- The logs are small and clean, while a real investigation deals with millions of messy log lines where the attack is hidden among normal activity.
