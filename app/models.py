from datetime import datetime, timedelta, timezone

from flask_sqlalchemy import SQLAlchemy


db = SQLAlchemy()


class SecurityEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(160), nullable=False)
    detail = db.Column(db.String(500), nullable=False, default="")
    severity = db.Column(db.String(16), nullable=False, default="Low")
    source_ip = db.Column(db.String(45), nullable=False, default="—")
    username = db.Column(db.String(120), nullable=False, default="Unknown")
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    status = db.Column(db.String(24), nullable=False, default="Open", index=True)
    event_type = db.Column(db.String(40), nullable=False, default="imported", index=True)

    def to_dict(self):
        timestamp = self.timestamp
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return {
            "id": self.id,
            "title": self.title,
            "detail": self.detail,
            "severity": self.severity,
            "ip": self.source_ip,
            "user": self.username,
            "timestamp": timestamp.isoformat(),
            "status": self.status,
            "type": self.event_type,
        }


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(48), nullable=False, index=True)
    detail = db.Column(db.String(250), nullable=False, default="")
    timestamp = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
    )

    def to_dict(self):
        timestamp = self.timestamp
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return {
            "id": self.id,
            "action": self.action,
            "detail": self.detail,
            "timestamp": timestamp.isoformat(),
        }


class WatchedFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_path = db.Column(db.String(1024), nullable=False, unique=True)
    digest = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(16), nullable=False)


def seed_demo_events():
    if SecurityEvent.query.first():
        return

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    samples = [
        ("Repeated failed logins", "7 authentication failures for admin", "Critical", "185.220.101.42", "admin", 4, "failed_login", "Open"),
        ("Repeated failed logins", "6 authentication failures for analyst", "High", "45.155.205.18", "analyst", 18, "failed_login", "Open"),
        ("New privileged account", "Account created with administrator role", "High", "10.0.4.21", "it-admin", 46, "account_change", "Open"),
        ("Unusual sign-in time", "Successful sign-in outside normal hours", "Medium", "172.16.8.35", "j.smith", 93, "login", "Open"),
        ("Endpoint protection updated", "Security definitions updated successfully", "Low", "10.0.2.14", "SYSTEM", 152, "system", "Resolved"),
        ("Repeated failed logins", "5 authentication failures for service", "High", "91.240.118.12", "service", 231, "failed_login", "Open"),
        ("Firewall policy changed", "Inbound rule modified by administrator", "Medium", "10.0.4.21", "it-admin", 308, "config_change", "Resolved"),
        ("Successful authentication", "User signed in from a recognized device", "Low", "192.168.1.55", "m.lee", 402, "login", "Resolved"),
    ]
    db.session.add_all(
        [
            SecurityEvent(
                title=title,
                detail=detail,
                severity=severity,
                source_ip=source_ip,
                username=username,
                timestamp=now - timedelta(minutes=minutes_ago),
                event_type=event_type,
                status=status,
            )
            for title, detail, severity, source_ip, username, minutes_ago, event_type, status in samples
        ]
    )
    db.session.commit()
