"""Create a fresh, isolated demonstration workspace. No attack traffic is sent."""
from pathlib import Path
import tempfile
from sentinel.store import Store
from sentinel.integrity import snapshot
from sentinel.cli import scan
from sentinel.logs import analyse


def main():
    workspace = Path(tempfile.mkdtemp(prefix='sentinel-demo-'))
    root = workspace/'monitored'; root.mkdir()
    (root/'config.txt').write_text('mode=normal\n')
    (root/'config.txt').chmod(0o644)
    (root/'old.txt').write_text('demo')
    store = Store(workspace/'events.sqlite')
    files, warnings = snapshot(root)
    if warnings:
        raise RuntimeError(warnings)
    store.set_baseline(root.resolve(), files)
    (root/'config.txt').write_text('mode=changed\n')
    (root/'config.txt').chmod(0o600)
    (root/'new.txt').write_text('new demo file')
    (root/'old.txt').unlink()
    print('Scan:', scan(store, root))
    log = workspace/'sample-auth.log'
    log.write_text('sshd: Failed password for lab-user from 192.0.2.20 port 12345 ssh2\n'*5)
    store.record(analyse(log))
    print('Summary:', store.summary())
    print('The login events are synthetic fixtures, not observed attacks.')
    print('Database:', store.path)
    print(f'Launch: sentinel --db "{store.path}" serve')
    print('The demo files remain in this temporary directory for inspection.')


if __name__ == '__main__':
    main()
