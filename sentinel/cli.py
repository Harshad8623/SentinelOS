import argparse
import json
import os
from pathlib import Path
import time
from sentinel.store import Store
from sentinel.integrity import snapshot, compare
from sentinel.logs import analyse
from sentinel.host import host_snapshot


def scan(store, root):
    root = Path(root).resolve(strict=True)
    if store.root() != str(root):
        raise ValueError('No matching baseline. Run baseline first for this directory.')
    current, errors = snapshot(root)
    events = compare(store.baseline(), current, incomplete=bool(errors))
    events += [('scan_warning', 'low', str(root), e, 'integrity') for e in errors]
    store.record(events)
    return {'files': len(current), 'events': len(events), 'warnings': len(errors)}


def main():
    parser = argparse.ArgumentParser(description='Local endpoint security monitoring lab')
    parser.add_argument('--db', default='sentinel.sqlite')
    sub = parser.add_subparsers(dest='command', required=True)
    baseline = sub.add_parser('baseline'); baseline.add_argument('root'); baseline.add_argument('--replace', action='store_true')
    scanner = sub.add_parser('scan'); scanner.add_argument('root')
    watch = sub.add_parser('watch'); watch.add_argument('root'); watch.add_argument('--interval', type=int, default=30)
    logs = sub.add_parser('logs'); logs.add_argument('path'); logs.add_argument('--threshold', type=int, default=5)
    sub.add_parser('host')
    sub.add_parser('serve')
    args = parser.parse_args()
    try:
        store = Store(args.db)
        if args.command == 'baseline':
            root = Path(args.root).resolve(strict=True)
            if store.path.resolve().is_relative_to(root):
                raise ValueError('Keep the database outside the monitored directory.')
            if store.root() and not args.replace:
                raise ValueError('Baseline already exists; use --replace only after reviewing changes.')
            files, errors = snapshot(root)
            if errors:
                raise ValueError('Baseline incomplete: ' + '; '.join(errors[:5]))
            store.set_baseline(root, files)
            result = {'baseline_files': len(files)}
        elif args.command == 'scan':
            result = scan(store, args.root)
        elif args.command == 'watch':
            if args.interval < 5:
                raise ValueError('Minimum scan interval is five seconds.')
            while True:
                print(json.dumps(scan(store, args.root)), flush=True)
                time.sleep(args.interval)
        elif args.command == 'logs':
            events = analyse(args.path, args.threshold); store.record(events); result = {'events': len(events)}
        elif args.command == 'host':
            result = host_snapshot()
        else:
            import uvicorn
            from sentinel.api import create_app
            uvicorn.run(create_app(args.db, os.environ.get('SENTINEL_TOKEN')), host='127.0.0.1', port=8000)
            return
        print(json.dumps(result, indent=2))
    except (ValueError, OSError) as exc:
        parser.exit(2, f'Error: {exc}\n')
    except KeyboardInterrupt:
        return


if __name__ == '__main__':
    main()
