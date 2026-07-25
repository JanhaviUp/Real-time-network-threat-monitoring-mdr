import time
from pathlib import Path

from log_generator import build_custom_alert, write_alert


WATCHED_DIR = Path(__file__).resolve().parent.parent / "watched_activity"
POLL_INTERVAL = 2
_monitor_thread = None

HIGH_RISK_EXTENSIONS = {".exe", ".bat", ".ps1", ".dll", ".js"}
MEDIUM_RISK_EXTENSIONS = {".zip", ".rar", ".7z", ".csv"}


def ensure_watched_directory():
    WATCHED_DIR.mkdir(parents=True, exist_ok=True)


def get_file_snapshot():
    snapshot = {}
    for path in WATCHED_DIR.iterdir():
        if path.is_file():
            stats = path.stat()
            snapshot[str(path)] = {
                "name": path.name,
                "suffix": path.suffix.lower(),
                "mtime": stats.st_mtime,
                "size": stats.st_size,
            }
    return snapshot


def classify_severity(file_suffix, event_type):
    if event_type == "deleted":
        return 10
    if file_suffix in HIGH_RISK_EXTENSIONS:
        return 15
    if file_suffix in MEDIUM_RISK_EXTENSIONS:
        return 10
    return 5


def build_description(file_name, event_type):
    descriptions = {
        "created": f"New file created in watched folder: {file_name}",
        "modified": f"File modified in watched folder: {file_name}",
        "deleted": f"File deleted from watched folder: {file_name}",
    }
    return descriptions.get(event_type, f"File activity detected: {file_name}")


def log_file_event(file_name, file_suffix, event_type):
    alert = build_custom_alert(
        severity=classify_severity(file_suffix, event_type),
        description=build_description(file_name, event_type),
        agent="file-monitor-01",
        source_ip="127.0.0.1",
    )
    write_alert(alert, prefix="Detected file activity")


def run_activity_monitor_loop():
    ensure_watched_directory()
    print(f"Watching folder activity in {WATCHED_DIR}")
    previous_snapshot = get_file_snapshot()

    while True:
        time.sleep(POLL_INTERVAL)
        current_snapshot = get_file_snapshot()

        previous_paths = set(previous_snapshot.keys())
        current_paths = set(current_snapshot.keys())

        created_paths = current_paths - previous_paths
        deleted_paths = previous_paths - current_paths
        shared_paths = current_paths & previous_paths

        for path in created_paths:
            file_info = current_snapshot[path]
            log_file_event(file_info["name"], file_info["suffix"], "created")

        for path in deleted_paths:
            file_info = previous_snapshot[path]
            log_file_event(file_info["name"], file_info["suffix"], "deleted")

        for path in shared_paths:
            previous_info = previous_snapshot[path]
            current_info = current_snapshot[path]
            if (
                previous_info["mtime"] != current_info["mtime"]
                or previous_info["size"] != current_info["size"]
            ):
                log_file_event(current_info["name"], current_info["suffix"], "modified")

        previous_snapshot = current_snapshot

