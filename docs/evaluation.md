# Evaluation

Development-container measurements, not production performance guarantees. Re-run these checks on your own machine.

- Automated pytest suite: 11 passed (file differences, missing files, symlinks, incomplete scans, wrong root, log thresholds, authentication, filter validation, CSV escaping, token length and host snapshot).
- C helper: compiled with GCC using `-std=c11 -Wall -Wextra -Werror -O2`; ran successfully on Linux.
- File scan benchmark: 500 generated files of 4,096 bytes each (2,048,000 bytes total); one measured run took 0.014890 seconds with zero errors. The benchmark uses small repeated data in a temporary directory; caching and hardware affect results. It is not a comparative benchmark.
- No real attack traffic, malware, external networks or production systems were used.
- Docker image and interactive browser rendering have not been independently tested. GitHub Actions configuration is included, but not executed on GitHub.
