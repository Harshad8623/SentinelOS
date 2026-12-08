"""Collect a small, read-only snapshot of the current host."""
import psutil


def processes(limit=10):
    rows = []
    for proc in psutil.process_iter(['pid', 'name', 'memory_info', 'status']):
        try:
            p = proc.info
            mem = p['memory_info']
            rows.append({'pid': p['pid'], 'name': p['name'] or '?', 'status': p['status'],
                         'rss_bytes': mem.rss if mem else 0})
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return sorted(rows, key=lambda p: p['rss_bytes'], reverse=True)[:limit]


def host_snapshot():
    return {'cpu_percent': psutil.cpu_percent(interval=0.1), 'memory_percent': psutil.virtual_memory().percent,
            'process_count': len(psutil.pids()), 'top_processes': processes()}
