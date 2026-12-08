"""Measure local scanning on generated, non-sensitive test files."""
import json
from pathlib import Path
import tempfile
import time
from sentinel.integrity import snapshot

if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for i in range(500):
            (root/f'{i}.txt').write_bytes(b'x'*4096)
        start=time.perf_counter(); files, errors=snapshot(root); elapsed=time.perf_counter()-start
        print(json.dumps({'files':len(files),'bytes':500*4096,'seconds':round(elapsed,6),'errors':len(errors)},indent=2))
