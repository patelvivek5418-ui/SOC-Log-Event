import os
from pathlib import Path

from flask import Flask, render_template

from .models import db, seed_demo_events
from .routes import main


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SQLALCHEMY_DATABASE_URI=os.environ.get(
            "DATABASE_URL", "sqlite:///soc_sentinel.sqlite"
        ),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,
        SEED_DEMO_DATA=True,
        LOG_WATCH_DIRECTORY=os.environ.get("LOG_WATCH_DIRECTORY"),
        LOG_WATCH_RECURSIVE=True,
        LOG_WATCH_INTERVAL=5,
    )
    if test_config:
        app.config.update(test_config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    if not app.config["LOG_WATCH_DIRECTORY"]:
        app.config["LOG_WATCH_DIRECTORY"] = str(Path(app.instance_path) / "logs")
    Path(app.config["LOG_WATCH_DIRECTORY"]).mkdir(parents=True, exist_ok=True)
    db.init_app(app)
    app.register_blueprint(main)

    with app.app_context():
        db.create_all()
        if app.config["SEED_DEMO_DATA"]:
            seed_demo_events()

    @app.errorhandler(413)
    def file_too_large(_error):
        return {"error": "The uploaded file exceeds the 10 MB limit."}, 413

    @app.get("/")
    def dashboard():
        from .models import SecurityEvent

        events = SecurityEvent.query.order_by(SecurityEvent.timestamp.desc()).all()
        alert_events = [
            event for event in events if event.severity in {"Critical", "High", "Medium"}
        ]
        open_events = [event for event in events if event.status != "Resolved"]
        failed_logins = [event for event in events if event.event_type == "failed_login"]
        flagged_ips = {
            event.source_ip
            for event in failed_logins
            if event.source_ip and event.severity in {"Critical", "High"}
        }
        stats = {
            "total_events": len(events),
            "open_alerts": len(open_events),
            "critical_alerts": sum(
                event.severity == "Critical" and event.status != "Resolved"
                for event in events
            ),
            "failed_logins": len(failed_logins),
            "flagged_ips": len(flagged_ips),
            "severity": {
                severity: sum(event.severity == severity for event in alert_events)
                for severity in ("Critical", "High", "Medium", "Low")
            },
        }
        return render_template("index.html", events=events[:8], stats=stats)

    return app
