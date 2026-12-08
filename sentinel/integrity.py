"""Compare an explicitly selected directory with a trusted baseline."""
import hashlib
import os
from pathlib import Path
import stat

MAX_BYTES = 16 * 1024 * 1024


def snapshot(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir() or root == Path('/'):
        raise ValueError('Choose a dedicated monitoring directory, not the filesystem root.')
    result = {}
    errors = []
    for directory, dirs, names in os.walk(root, followlinks=False, onerror=lambda e: errors.append(str(e))):
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
        for name in sorted(names):
            path = Path(directory) / name
            key = path.relative_to(root).as_posix()
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                if info.st_size > MAX_BYTES:
                    errors.append(f'{key}: exceeds size limit')
                    continue
                # O_NOFOLLOW guards against the final path being replaced by a symlink.
                fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, 'O_NOFOLLOW', 0))
                with os.fdopen(fd, 'rb') as f:
                    before = os.fstat(f.fileno())
                    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
                        raise OSError('file changed or exceeds size limit')
                    digest = hashlib.sha256()
                    total = 0
                    while chunk := f.read(65536):
                        total += len(chunk)
                        if total > MAX_BYTES:
                            raise OSError('file grew beyond size limit')
                        digest.update(chunk)
                    after = os.fstat(f.fileno())
                    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                        raise OSError('file changed during scan')
                    result[key] = (digest.hexdigest(), stat.S_IMODE(after.st_mode))
            except OSError as exc:
                errors.append(f'{key}: {exc}')
    return result, errors


def compare(previous, current, *, incomplete=False):
    events = []
    for path in sorted(current.keys() - previous.keys()):
        events.append(('file_added', 'low', path, 'Not present in baseline', 'integrity'))
    if not incomplete:
        for path in sorted(previous.keys() - current.keys()):
            events.append(('file_missing', 'high', path, 'Baseline file not found', 'integrity'))
    for path in sorted(previous.keys() & current.keys()):
        old_digest, old_mode = previous[path]
        digest, mode = current[path]
        if digest != old_digest:
            events.append(('file_modified', 'high', path, 'SHA-256 digest differs', 'integrity'))
        if mode != old_mode:
            events.append(('permission_changed', 'medium', path, f'{old_mode:o} -> {mode:o}', 'integrity'))
    return events
