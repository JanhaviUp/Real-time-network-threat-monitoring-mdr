import time
from pathlib import Path

from flask import Flask, render_template

DASHBOARD_ACCESS_ALERT_COOLDOWN_SECONDS = 60
_last_dashboard_access_alert_at = 0.0


def should_log_dashboard_access():
    global _last_dashboard_access_alert_at

    now = time.time()
    if now - _last_dashboard_access_alert_at < DASHBOARD_ACCESS_ALERT_COOLDOWN_SECONDS:
        return False

    _last_dashboard_access_alert_at = now
    return True


def create_app():
    from routes.alert_routes import alert_blueprint
    from utils.activity_monitor import WATCHED_DIR

    project_root = Path(__file__).resolve().parent.parent
    app = Flask(
        __name__,
        template_folder=str(project_root / "templates"),
        static_folder=str(project_root / "static"),
    )

    app.register_blueprint(alert_blueprint)

    @app.route("/")
    def index():
        return render_template("index.html", watched_dir=str(WATCHED_DIR))

    app.config["WATCHED_ACTIVITY_DIR"] = str(WATCHED_DIR)

    return app
