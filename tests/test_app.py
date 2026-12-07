import io
import tempfile
import unittest
from pathlib import Path

from app import create_app
from app.folder_watcher import scan_log_directory
from app.models import AuditLog, SecurityEvent, db


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.watch_directory = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite://",
                "SEED_DEMO_DATA": True,
                "LOG_WATCH_DIRECTORY": self.watch_directory.name,
                "LOG_WATCH_RECURSIVE": True,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        self.watch_directory.cleanup()

    def test_dashboard_renders_seeded_metrics(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Security overview", response.data)
        self.assertIn(b"185.220.101.42", response.data)

    def test_import_detects_repeated_failed_logins(self):
        log_lines = "\n".join(
            f"2026-12-03T10:00:0{index}Z authentication failed user=test source_ip=203.0.113.8"
            for index in range(5)
        )
        response = self.client.post(
            "/api/import",
            data={"file": (io.BytesIO(log_lines.encode()), "auth.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json["imported"], 5)
        imported = [event for event in response.json["events"] if event["ip"] == "203.0.113.8"]
        self.assertEqual(len(imported), 5)
        self.assertTrue(all(event["severity"] == "High" for event in imported))
        self.assertTrue(all(event["title"] == "Repeated failed logins" for event in imported))
        history = self.client.get("/api/history")
        self.assertIn("log_file_imported", [entry["action"] for entry in history.json["history"]])

    def test_folder_watcher_imports_nested_file_only_once(self):
        nested_directory = Path(self.watch_directory.name) / "nested"
        nested_directory.mkdir()
        log_file = nested_directory / "auth.log"
        log_file.write_text(
            "\n".join(
                f"2026-12-03T10:00:0{index}Z authentication failed user=test source_ip=203.0.113.8"
                for index in range(5)
            ),
            encoding="utf-8",
        )

        stable_files = {}
        self.assertEqual(scan_log_directory(self.app, stable_files), 0)
        self.assertEqual(scan_log_directory(self.app, stable_files), 5)
        self.assertEqual(scan_log_directory(self.app, stable_files), 0)
        with self.app.app_context():
            imported = SecurityEvent.query.filter_by(source_ip="203.0.113.8").all()
            self.assertEqual(len(imported), 5)
            self.assertEqual(
                AuditLog.query.filter_by(action="folder_file_imported").count(),
                1,
            )
            self.assertEqual(
                AuditLog.query.filter_by(action="detection_generated").count(),
                1,
            )

    def test_history_rejects_unrecognized_actions(self):
        response = self.client.post(
            "/api/history",
            json={"action": "execute arbitrary command", "detail": ""},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/api/history").json["history"], [])

    def test_history_records_selected_dashboard_actions(self):
        response = self.client.post(
            "/api/history",
            json={"action": "severity_filter_selected", "detail": "High"},
        )
        self.assertEqual(response.status_code, 201)
        alert_selection = self.client.post(
            "/api/history",
            json={"action": "alert_selected", "detail": "42:selected"},
        )
        self.assertEqual(alert_selection.status_code, 201)
        low_filter = self.client.post(
            "/api/history",
            json={"action": "alert_category_filter_selected", "detail": "low:selected"},
        )
        self.assertEqual(low_filter.status_code, 201)
        history = self.client.get("/api/history").json["history"]
        self.assertIn("severity_filter_selected", [entry["action"] for entry in history])
        selected_entry = next(entry for entry in history if entry["action"] == "alert_selected")
        self.assertEqual(selected_entry["detail"], "42:selected")

    def test_invalid_upload_is_reported(self):
        response = self.client.post(
            "/api/import",
            data={"file": (io.BytesIO(b"nope"), "events.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Supported file types", response.json["error"])

    def test_event_can_be_resolved(self):
        with self.app.app_context():
            event_id = db.session.query(SecurityEvent.id).filter_by(status="Open").first()[0]
        response = self.client.post(f"/api/events/{event_id}/resolve")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["event"]["status"], "Resolved")

    def test_bulk_resolve_updates_selected_alerts_and_records_history(self):
        with self.app.app_context():
            event_ids = [
                event.id
                for event in SecurityEvent.query.filter(
                    SecurityEvent.status == "Open",
                    SecurityEvent.severity.in_(("Critical", "High", "Medium")),
                ).limit(2)
            ]
        response = self.client.post("/api/events/bulk-resolve", json={"ids": event_ids})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["resolved"], 2)
        with self.app.app_context():
            self.assertTrue(
                all(
                    db.session.get(SecurityEvent, event_id).status == "Resolved"
                    for event_id in event_ids
                )
            )
            self.assertEqual(
                AuditLog.query.filter_by(action="alerts_bulk_resolved").count(),
                1,
            )

    def test_bulk_resolve_rejects_unknown_severity(self):
        with self.app.app_context():
            event = SecurityEvent.query.filter_by(severity="Low").first()
            event.severity = "Uncategorized"
            event_id = event.id
            db.session.commit()
        response = self.client.post("/api/events/bulk-resolve", json={"ids": [event_id]})
        self.assertEqual(response.status_code, 400)

    def test_bulk_resolve_includes_low_alerts(self):
        with self.app.app_context():
            event = SecurityEvent.query.filter_by(severity="Low").first()
            event.status = "Open"
            event_id = event.id
            db.session.commit()
        response = self.client.post("/api/events/bulk-resolve", json={"ids": [event_id]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["resolved"], 1)

    def test_only_resolved_alerts_can_be_deleted(self):
        with self.app.app_context():
            resolved_id = SecurityEvent.query.filter_by(
                status="Resolved", severity="Medium"
            ).first().id
            open_id = SecurityEvent.query.filter_by(status="Open", severity="High").first().id

        rejected = self.client.delete(f"/api/events/{open_id}")
        self.assertEqual(rejected.status_code, 409)
        deleted = self.client.delete(f"/api/events/{resolved_id}")
        self.assertEqual(deleted.status_code, 200)
        with self.app.app_context():
            self.assertIsNone(db.session.get(SecurityEvent, resolved_id))
            self.assertEqual(AuditLog.query.filter_by(action="alert_deleted").count(), 1)

    def test_bulk_delete_accepts_only_resolved_alerts(self):
        with self.app.app_context():
            resolved_id = SecurityEvent.query.filter_by(
                status="Resolved", severity="Medium"
            ).first().id
            open_id = SecurityEvent.query.filter_by(status="Open", severity="High").first().id

        rejected = self.client.post(
            "/api/events/bulk-delete",
            json={"ids": [resolved_id, open_id]},
        )
        self.assertEqual(rejected.status_code, 409)
        deleted = self.client.post("/api/events/bulk-delete", json={"ids": [resolved_id]})
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(deleted.json["deleted"], 1)
        with self.app.app_context():
            resolved_low_id = SecurityEvent.query.filter_by(
                status="Resolved", severity="Low"
            ).first().id
        deleted_low = self.client.post(
            "/api/events/bulk-delete",
            json={"ids": [resolved_low_id]},
        )
        self.assertEqual(deleted_low.status_code, 200)
        self.assertEqual(deleted_low.json["deleted"], 1)

    def test_history_entries_can_be_deleted_singly_or_in_bulk(self):
        with self.app.app_context():
            entries = [
                AuditLog(action="test_history", detail=str(index))
                for index in range(3)
            ]
            db.session.add_all(entries)
            db.session.commit()
            entry_ids = [entry.id for entry in entries]

        single = self.client.delete(f"/api/history/{entry_ids[0]}")
        self.assertEqual(single.status_code, 200)
        bulk = self.client.post(
            "/api/history/bulk-delete",
            json={"ids": entry_ids[1:]},
        )
        self.assertEqual(bulk.status_code, 200)
        self.assertEqual(bulk.json["deleted"], 2)
        self.assertEqual(self.client.get("/api/history").json["history"], [])

    def test_report_is_csv(self):
        response = self.client.get("/report.csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response.content_type)
        self.assertIn(b"source_ip", response.data)
        history = self.client.get("/api/history").json["history"]
        self.assertIn("report_exported", [entry["action"] for entry in history])


if __name__ == "__main__":
    unittest.main()
