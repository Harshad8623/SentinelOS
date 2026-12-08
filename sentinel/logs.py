"""Analyse a user-supplied, bounded authentication log (offline)."""
from collections import Counter
import re

FAILED = re.compile(r'Failed password for (?:invalid user )?\S+ from (\S+)')
MAX_LOG = 8 * 1024 * 1024


def analyse(path, threshold=5):
    if threshold < 1:
        raise ValueError('threshold must be positive')
    with open(path, 'rb') as stream:
        data = stream.read(MAX_LOG + 1)
    if len(data) > MAX_LOG:
        raise ValueError('Log exceeds 8 MiB; provide a smaller excerpt.')
    counts = Counter()
    for line in data.decode('utf-8', errors='replace').splitlines():
        if match := FAILED.search(line):
            counts[match.group(1)] += 1
    return [('failed_login_threshold', 'medium', source, f'{count} matching failed logins in supplied excerpt', 'auth_log')
            for source, count in sorted(counts.items()) if count >= threshold]
