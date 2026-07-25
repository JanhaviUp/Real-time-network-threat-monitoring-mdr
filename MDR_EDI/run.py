import os

from app import create_app
from utils.activity_monitor import ensure_watched_directory, run_activity_monitor_loop
from app.utils.network_monitor import run_network_monitor_loop
import threading


app = create_app()


if __name__ == "__main__":
    debug_mode = os.environ.get("MINI_SIEM_DEBUG", "1") != "0"

    if os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not debug_mode:
        ensure_watched_directory()
        monitor_thread = threading.Thread(
            target=run_activity_monitor_loop,
            daemon=True,
            name="mini-siem-activity-monitor",
        )
        monitor_thread.start()
        network_monitor_thread = threading.Thread(
            target=run_network_monitor_loop,
            daemon=True,
            name="mini-siem-network-monitor",
        )
        network_monitor_thread.start()

    app.run(debug=debug_mode)
