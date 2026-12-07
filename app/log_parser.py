import csv
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone


ALLOWED_EXTENSIONS = {".csv", ".json", ".log", ".txt"}
SEVERITIES = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TIMESTAMP_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)


def normalize_severity(value, fallback):
    return SEVERITIES.get(str(value or "").strip().lower(), fallback)


def parse_timestamp(value):
    if not value:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _event(title, detail, severity, source_ip, username, timestamp, event_type):
    return {
        "title": str(title)[:160],
        "detail": str(detail)[:500],
        "severity": normalize_severity(severity, "Low"),
        "source_ip": str(source_ip or "—")[:45],
        "username": str(username or "Unknown")[:120],
        "timestamp": parse_timestamp(timestamp),
        "status": "Open",
        "event_type": event_type,
    }


def _from_fields(fields, detail=""):
    normalized = {str(key).strip().lower(): value for key, value in fields.items()}
    message = str(
        normalized.get("message")
        or normalized.get("event")
        or normalized.get("description")
        or detail
        or "Imported security event"
    )
    combined = f"{message} {normalized.get('status', '')} {normalized.get('result', '')}"
    failed = bool(re.search(r"fail|denied|invalid password|logon failure", combined, re.I))
    successful = bool(re.search(r"success|logged in|authenticated", combined, re.I))
    event_type = "failed_login" if failed else "login" if successful else "imported"
    fallback = "Medium" if failed else "Low"
    return _event(
        normalized.get("title") or ("Failed login attempt" if failed else message),
        message,
        normalized.get("severity") or normalized.get("level") or fallback,
        normalized.get("source_ip")
        or normalized.get("src_ip")
        or normalized.get("client_ip")
        or normalized.get("ip"),
        normalized.get("username") or normalized.get("user") or normalized.get("account"),
        normalized.get("timestamp")
        or normalized.get("datetime")
        or normalized.get("date")
        or normalized.get("time"),
        event_type,
    )


def _parse_text_line(line):
    ip_match = IP_PATTERN.search(line)
    failed = bool(
        re.search(r"failed|failure|invalid password|authentication error|logon failure", line, re.I)
    )
    successful = bool(re.search(r"success|logged in|login succeeded|authenticated", line, re.I))
    recognizable = re.search(
        r"firewall|malware|virus|privilege|account created|policy changed", line, re.I
    )
    if not ip_match and not failed and not successful and not recognizable:
        return None

    user_match = re.search(
        r"(?:user|account|username)[=: ]+[\"']?([a-z0-9._$-]+)", line, re.I
    )
    timestamp_match = TIMESTAMP_PATTERN.search(line)
    event_type = "failed_login" if failed else "login" if successful else "imported"
    fallback_severity = "Medium" if failed else "Low"
    return _event(
        "Failed login attempt" if failed else "Successful authentication" if successful else "Imported security event",
        line.strip(),
        fallback_severity,
        ip_match.group(0) if ip_match else "—",
        user_match.group(1) if user_match else "Unknown",
        timestamp_match.group(0) if timestamp_match else None,
        event_type,
    )


def parse_log_content(filename, content):
    suffix = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if suffix not in ALLOWED_EXTENSIONS:
        raise ValueError("Supported file types are .log, .txt, .csv, and .json.")

    if suffix == ".json":
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as error:
            raise ValueError("The uploaded file contains invalid JSON.") from error
        records = parsed if isinstance(parsed, list) else parsed.get("events", [parsed]) if isinstance(parsed, dict) else None
        if not isinstance(records, list):
            raise ValueError("JSON must contain an event object or an events array.")
        events = [_from_fields(record) for record in records if isinstance(record, dict)]
    elif suffix == ".csv":
        reader = csv.DictReader(io.StringIO(content))
        if not reader.fieldnames:
            raise ValueError("The CSV file must include a header row.")
        events = [_from_fields(record) for record in reader]
    else:
        events = [
            event
            for line in content.splitlines()
            if line.strip()
            for event in [_parse_text_line(line)]
            if event is not None
        ]

    if not events:
        raise ValueError("No recognizable security events were found.")

    failures_per_ip = Counter(
        event["source_ip"]
        for event in events
        if event["event_type"] == "failed_login" and event["source_ip"] != "—"
    )
    for event in events:
        if (
            event["event_type"] == "failed_login"
            and failures_per_ip[event["source_ip"]] >= 5
        ):
            event["title"] = "Repeated failed logins"
            event["severity"] = "High"
    return events
