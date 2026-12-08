from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sqlite3


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS baseline (
                path TEXT PRIMARY KEY, digest TEXT NOT NULL, mode INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL,
                kind TEXT NOT NULL, severity TEXT NOT NULL, subject TEXT NOT NULL,
                detail TEXT NOT NULL, source TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
            """)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def baseline(self):
        with self.connect() as db:
            return {r['path']: (r['digest'], r['mode']) for r in db.execute('SELECT * FROM baseline')}

    def root(self):
        with self.connect() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='root'").fetchone()
            return row['value'] if row else None

    def set_baseline(self, root, snapshot):
        with self.connect() as db:
            db.execute('DELETE FROM baseline')
            db.executemany('INSERT INTO baseline VALUES (?, ?, ?)', [(p, *v) for p, v in snapshot.items()])
            db.execute("INSERT OR REPLACE INTO metadata VALUES ('root', ?)", (str(root),))

    def record(self, events):
        with self.connect() as db:
            db.executemany('INSERT INTO events(timestamp,kind,severity,subject,detail,source) VALUES (?,?,?,?,?,?)',
                           [(utc_now(), *e) for e in events])

    def recent(self, limit=100, severity=None):
        with self.connect() as db:
            query = 'SELECT * FROM events'
            params = []
            if severity:
                query += ' WHERE severity=?'
                params.append(severity)
            query += ' ORDER BY id DESC LIMIT ?'
            params.append(limit)
            return [dict(r) for r in db.execute(query, params)]

    def summary(self):
        with self.connect() as db:
            counts = {r['severity']: r['n'] for r in db.execute('SELECT severity, COUNT(*) AS n FROM events GROUP BY severity')}
            return {'baseline_files': db.execute('SELECT COUNT(*) FROM baseline').fetchone()[0],
                    'events': sum(counts.values()), 'by_severity': counts}
