# Record your own proof of concept (about 4 minutes)

1. Introduce the project and distinguish detection from prevention (30 seconds).
2. Show the architecture. Explain what SHA-256 is and why the baseline lives outside the watched directory (45 seconds).
3. Run `python demo/run_demo.py`. Explain that the failed login lines are generated fixtures and that no network attack is performed (45 seconds).
4. Start the local dashboard using the printed DB path. Keep the token off-screen. Show high severity filters, host process data and export (60 seconds).
5. Run `make test` and `make native`; explain what `/proc` is and why the C helper is independent (45 seconds).
6. Discuss limitations: local trust, polling, repeated alerts, no kernel instrumentation, no malware classification (30 seconds).

Record on your own Ubuntu or WSL2 system. Verify results there and explain the code in your own words. A video link is not included until you have recorded one. Use an unlisted video if desired, but check its permissions before submitting.

## Interview practice

- Why SHA-256 rather than storing file contents? A fixed-length digest can identify changes without storing the contents; it does not encrypt or recover a file.
- Why does a hash mismatch not prove an attack? Legitimate edits also change the digest.
- What does RSS mean? Resident set size, memory currently resident for the process; shared pages may be counted in multiple processes.
- Why is `/proc` different from ordinary files? It is a virtual filesystem exposing kernel and process information.
- Why use a baseline? A trusted initial state provides a reference for later comparisons.
- Why no root permissions? The prototype needs only read permissions on chosen files and visible host data, reducing privilege exposure.
- How would you improve it? Add inotify with overflow recovery, deduplicated events, time-windowed login correlation, tamper-evident remote logging and a hardened authentication design.
