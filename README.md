# SentinelOS

A small Linux endpoint-security lab that tracks file changes and reviews host information and authentication events. It is intended for learning and demonstration on a machine or directory you own. It is not an enterprise EDR, malware detector or intrusion-prevention system.

## What it does

- Records a SHA-256 and permission baseline for regular files in an explicitly chosen directory.
- Reports added, removed, modified and permission-changed files. Skips symlinks and reports incomplete scans.
- Provides scheduled polling through a local CLI (no hidden service).
- Reads CPU, memory and visible process information using psutil.
- Analyses an offline SSH authentication log excerpt for repeated failed-login messages.
- Stores events in SQLite and provides a token-protected FastAPI dashboard and CSV export.
- Includes a small C program that counts numeric entries in Linux `/proc`.

## Architecture

```mermaid
flowchart TD
    F[Selected directory] --> A[Integrity scanner]
    L[Offline SSH log excerpt] --> R[Login threshold rule]
    A --> S[(SQLite baseline and events)]
    R --> S
    S --> API[FastAPI read-only endpoints]
    P[psutil host snapshot] --> API
    API --> D[Local dashboard / CSV]
    C[C process counter] --> PROC[/Linux proc filesystem/]
```

The native helper is an independent OS learning exercise, not integrated into the Python agent. The API never accepts a path to scan; monitoring scope is chosen explicitly at the command line.

## Setup (Ubuntu or WSL2)

Install Python 3.10+ and optionally `gcc` and `make`. Run these commands inside the repository:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
make test
make native
```

## Quick demo

```bash
python demo/run_demo.py
```

This creates a new temporary directory, baselines two files, changes one file and its permissions, removes one file, adds one file and analyses a **synthetic** SSH log. Expected result: four file alerts plus one failed-login threshold alert. Copy the database path printed by the demo.

```bash
export SENTINEL_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf '%s\n' "$SENTINEL_TOKEN"
sentinel --db /path/printed/by/demo/events.sqlite serve
```

Open `http://127.0.0.1:8000`, enter the token and click Connect / refresh. Keep the server local. Stop it using Ctrl+C. Do not record the token in a video or commit it to GitHub.

## Monitor a directory manually

```bash
mkdir -p lab/monitored
printf 'mode=normal\n' > lab/monitored/settings.txt
sentinel --db lab/events.sqlite baseline lab/monitored
printf 'mode=changed\n' > lab/monitored/settings.txt
sentinel --db lab/events.sqlite scan lab/monitored
sentinel --db lab/events.sqlite watch lab/monitored --interval 30
```

Use a dedicated lab directory. Keep the database outside it. Stop polling with Ctrl+C. Repeated scans can record repeated alerts until the change is resolved or an explicitly reviewed baseline is replaced. Use `baseline --replace` only after reviewing changes. For offline authentication-log analysis use `sentinel --db lab/events.sqlite logs path/to/authorized-log-excerpt --threshold 5`. Do not commit actual host logs or private filenames.

## API

All data endpoints require `Authorization: Bearer <token>`. The HTML shell at `/` is public locally, but does not contain host data.

| Endpoint | Result |
|---|---|
| `GET /api/summary` | File baseline and event totals |
| `GET /api/host` | Current CPU, memory and top processes |
| `GET /api/events?severity=high&limit=100` | Filtered events |
| `GET /api/report.csv` | Latest 1,000 events as CSV |

## Tests and evaluation

```bash
python -m pytest -q
make native
python benchmarks/scan_benchmark.py
```

See [evaluation](docs/evaluation.md) for measured results and [threat model](docs/threat-model.md) for security assumptions. [Demo walkthrough](docs/demo-walkthrough.md) contains suggested steps for recording your own POC video.

## Optional Docker API

The Dockerfile runs the API as a non-root user. It is an optional example, not required for the host monitoring demo. Container CPU/process visibility differs from the host. For a clean empty database:

```bash
docker build -t sentinel-os .
docker run --rm -p 127.0.0.1:8000:8000 -e SENTINEL_TOKEN sentinel-os
```

The token must already be exported. To view host scan results, run the host CLI directly instead; the container does not collect host processes or mount host files. Docker execution has not been verified in this environment.

## Limitations

This is polling, not kernel-level monitoring. Hashes indicate differences, not whether changes are malicious. The local SQLite database is not tamper-proof. The log detector counts matches over a supplied excerpt rather than a sliding time window. No automated blocking, remote scanning, exploit code or privileged persistence is included. Directory traversal is not hardened against an attacker concurrently replacing parent directories. Do not use this as a security boundary on an untrusted filesystem.
