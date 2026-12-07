import csv
import io
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, Response, jsonify, request
from sqlalchemy import desc

from .log_parser import ALLOWED_EXTENSIONS, parse_log_content
from .models import AuditLog, SecurityEvent, db


main = Blueprint("main", __name__)
ALERT_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def _event_query():
    return SecurityEvent.query.order_by(desc(SecurityEvent.timestamp), desc(SecurityEvent.id))


def _is_valid_id_list(ids):
    return (
        isinstance(ids, list)
        and bool(ids)
        and all(type(item_id) is int and item_id > 0 for item_id in ids)
        and len(set(ids)) == len(ids)
    )


def _record_audit(action, detail=""):
    db.session.add(
        AuditLog(
            action=action,
            detail=str(detail)[:250],
            timestamp=datetime.now(timezone.utc).replace(tzinfo=None),
        )
    )


@main.get("/api/events")
def list_events():
    events = _event_query().all()
    return jsonify({"events": [event.to_dict() for event in events]})


@main.get("/api/history")
def list_history():
    history = AuditLog.query.order_by(desc(AuditLog.timestamp), desc(AuditLog.id)).limit(200)
    return jsonify({"history": [entry.to_dict() for entry in history.all()]})


@main.delete("/api/history/<int:entry_id>")
def delete_history_entry(entry_id):
    entry = db.session.get(AuditLog, entry_id)
    if entry is None:
        return jsonify({"error": "History entry not found."}), 404
    db.session.delete(entry)
    db.session.commit()
    return jsonify({"deleted": 1})


@main.post("/api/history/bulk-delete")
def delete_history_entries():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Provide history IDs as a JSON object."}), 400
    entry_ids = payload.get("ids")
    if not _is_valid_id_list(entry_ids):
        return jsonify({"error": "Provide a non-empty list of unique history IDs."}), 400

    entries = []
    for offset in range(0, len(entry_ids), 500):
        entries.extend(
            AuditLog.query.filter(AuditLog.id.in_(entry_ids[offset : offset + 500])).all()
        )
    if len(entries) != len(entry_ids):
        return jsonify({"error": "One or more selected history entries were not found."}), 404
    for entry in entries:
        db.session.delete(entry)
    db.session.commit()
    return jsonify({"deleted": len(entries)})


@main.post("/api/history")
def record_history():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Unsupported history action."}), 400
    action = payload.get("action")
    detail = payload.get("detail", "")
    allowed_actions = {
        "page_selected": {"dashboard", "alerts", "events", "incidents", "history"},
        "severity_filter_selected": {"all", "Critical", "High", "Medium", "Low"},
        "alert_category_filter_selected": {
            "critical:selected",
            "critical:cleared",
            "suspicious:selected",
            "suspicious:cleared",
            "low:selected",
            "low:cleared",
        },
        "alerts_select_all": {"selected", "cleared"},
        "history_select_all": {"selected", "cleared"},
        "event_search_used": {""},
        "list_search_used": {""},
        "history_search_used": {""},
        "file_picker_opened": {""},
        "file_selected": {".log", ".txt", ".csv", ".json"},
    }
    valid_row_selection = (
        isinstance(action, str)
        and action in {"alert_selected", "history_entry_selected"}
        and isinstance(detail, str)
        and len(detail) <= 24
        and detail.rsplit(":", 1)[0].isdecimal()
        and detail.rsplit(":", 1)[-1] in {"selected", "cleared"}
    )
    if (
        not isinstance(action, str)
        or not isinstance(detail, str)
        or (
            not valid_row_selection
            and (action not in allowed_actions or detail not in allowed_actions[action])
        )
    ):
        return jsonify({"error": "Unsupported history action."}), 400
    _record_audit(action, detail)
    db.session.commit()
    return jsonify({"recorded": True}), 201


@main.post("/api/import")
def import_logs():
    uploaded_file = request.files.get("file")
    if uploaded_file is None or not uploaded_file.filename:
        return jsonify({"error": "Choose a log file to import."}), 400
    if Path(uploaded_file.filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        return jsonify({"error": "Supported file types are .log, .txt, .csv, and .json."}), 400

    try:
        content = uploaded_file.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        return jsonify({"error": "The log file must use UTF-8 text encoding."}), 400
    try:
        parsed_events = parse_log_content(uploaded_file.filename, content)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    events = [SecurityEvent(**item) for item in parsed_events]
    db.session.add_all(events)
    _record_audit("log_file_imported", uploaded_file.filename)
    detections = sum(item["title"] == "Repeated failed logins" for item in parsed_events)
    if detections:
        _record_audit(
            "detection_generated",
            f"{detections} repeated failed login events in {uploaded_file.filename}",
        )
    db.session.commit()
    return jsonify({"imported": len(events), "events": [event.to_dict() for event in events]}), 201


@main.post("/api/events/<int:event_id>/resolve")
def resolve_event(event_id):
    event = db.session.get(SecurityEvent, event_id)
    if event is None:
        return jsonify({"error": "Event not found."}), 404
    event.status = "Resolved"
    _record_audit("event_resolved", str(event_id))
    db.session.commit()
    return jsonify({"event": event.to_dict()})


@main.post("/api/events/bulk-resolve")
def resolve_selected_events():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Provide alert IDs as a JSON object."}), 400
    event_ids = payload.get("ids")
    if not _is_valid_id_list(event_ids):
        return jsonify({"error": "Provide a non-empty list of unique alert IDs."}), 400

    events = []
    for offset in range(0, len(event_ids), 500):
        events.extend(
            SecurityEvent.query.filter(
                SecurityEvent.id.in_(event_ids[offset : offset + 500])
            ).all()
        )
    if len(events) != len(event_ids):
        return jsonify({"error": "One or more selected alerts were not found."}), 404
    if any(event.severity not in ALERT_SEVERITIES for event in events):
        return jsonify({"error": "One or more selected events are not security alerts."}), 400

    unresolved_events = [event for event in events if event.status != "Resolved"]
    for event in unresolved_events:
        event.status = "Resolved"
    _record_audit(
        "alerts_bulk_resolved",
        f"Resolved {len(unresolved_events)} of {len(event_ids)} selected alerts",
    )
    db.session.commit()
    return jsonify({"resolved": len(unresolved_events)})


@main.delete("/api/events/<int:event_id>")
def delete_resolved_alert(event_id):
    event = db.session.get(SecurityEvent, event_id)
    if event is None:
        return jsonify({"error": "Alert not found."}), 404
    if event.severity not in ALERT_SEVERITIES:
        return jsonify({"error": "This event is not a security alert."}), 400
    if event.status != "Resolved":
        return jsonify({"error": "Only resolved alerts can be deleted."}), 409

    db.session.delete(event)
    _record_audit("alert_deleted", str(event_id))
    db.session.commit()
    return jsonify({"deleted": 1})


@main.post("/api/events/bulk-delete")
def delete_resolved_alerts():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Provide alert IDs as a JSON object."}), 400
    event_ids = payload.get("ids")
    if not _is_valid_id_list(event_ids):
        return jsonify({"error": "Provide a non-empty list of unique alert IDs."}), 400

    events = []
    for offset in range(0, len(event_ids), 500):
        events.extend(
            SecurityEvent.query.filter(
                SecurityEvent.id.in_(event_ids[offset : offset + 500])
            ).all()
        )
    if len(events) != len(event_ids):
        return jsonify({"error": "One or more selected alerts were not found."}), 404
    if any(event.severity not in ALERT_SEVERITIES for event in events):
        return jsonify({"error": "One or more selected events are not security alerts."}), 400
    if any(event.status != "Resolved" for event in events):
        return jsonify({"error": "Only resolved alerts can be deleted."}), 409

    for event in events:
        db.session.delete(event)
    _record_audit("alerts_deleted", f"Deleted {len(events)} resolved alerts")
    db.session.commit()
    return jsonify({"deleted": len(events)})


@main.get("/report.csv")
def export_report():
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(
        ["timestamp", "severity", "title", "source_ip", "username", "status", "details"]
    )
    for event in _event_query().all():
        writer.writerow(
            [
                event.to_dict()["timestamp"],
                event.severity,
                event.title,
                event.source_ip,
                event.username,
                event.status,
                event.detail,
            ]
        )
    _record_audit("report_exported")
    db.session.commit()
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=soc-sentinel-report.csv"},
    )
