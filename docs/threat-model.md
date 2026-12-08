# Threat model

## Assets and scope

Protect the integrity of a chosen local file baseline and keep event/host data from casual unauthenticated access through the local API. Run as an ordinary user on a controlled Linux lab. The monitored directory and the event database should be writable only by appropriate local accounts. The database is outside the monitored directory.

## Controls

| Threat | Control | Remaining risk |
|---|---|---|
| Unexpected file content change | SHA-256 comparison | Legitimate edits also produce alerts |
| Changed access permissions | Compare mode bits | ACLs and ownership not tracked |
| Excessive input size | Per-file and log size limits | Many small files still consume resources |
| Symlink traversal | Skip symlink directories and files; O_NOFOLLOW on final file | Concurrent parent-directory replacement remains out of scope |
| Unauthorized local API request | Bearer token, constant-time comparison and localhost binding | Anyone with token can read data; no TLS or multi-user authorization |
| Malicious text in dashboard | DOM textContent and basic CSP | Inline script permitted; not a hardened web deployment |
| Spreadsheet formula injection | Prefix risky CSV cells with apostrophe | Import behavior depends on spreadsheet software |
| Tampering with baseline or database | Local OS permissions recommended | No cryptographic tamper-evidence or remote storage |

No claims about preventing compromise are made. Do not monitor other users' files without permission. Do not upload real logs, tokens or confidential paths to public repositories.
