import hashlib
import logging
import time
from pathlib import Path

from . import create_app
from .log_parser import ALLOWED_EXTENSIONS, parse_log_content
from .models import AuditLog, SecurityEvent, WatchedFile, db


MAX_WATCHED_FILE_BYTES = 10 * 1024 * 1024
logger = logging.getLogger(__name__)


def scan_log_directory(app, stable_files=None):
    root = Path(app.config["LOG_WATCH_DIRECTORY"]).resolve()
    root.mkdir(parents=True, exist_ok=True)
    candidates = root.rglob("*") if app.config["LOG_WATCH_RECURSIVE"] else root.iterdir()
    imported_count = 0

    with app.app_context():
        for candidate in sorted(candidates):
            if not candidate.is_file() or candidate.suffix.lower() not in ALLOWED_EXTENSIONS:
                continue
            try:
                relative_path = candidate.resolve().relative_to(root).as_posix()
            except ValueError:
                logger.warning("Skipping log file outside watched folder: %s", candidate)
                continue

            existing = WatchedFile.query.filter_by(file_path=relative_path).first()
            if existing is not None and existing.status == "imported":
                continue

            try:
                stat = candidate.stat()
            except OSError:
                logger.exception("Could not inspect watched log file: %s", candidate)
                continue
            state = (stat.st_size, stat.st_mtime_ns)
            if stable_files is not None:
                if stable_files.get(relative_path) != state:
                    stable_files[relative_path] = state
                    continue

            if stat.st_size > MAX_WATCHED_FILE_BYTES:
                digest = f"oversize:{stat.st_size}:{stat.st_mtime_ns}"
                if existing is not None and existing.digest == digest:
                    continue
                error = "The file exceeds the 10 MB limit."
                content = None
            else:
                try:
                    content_bytes = candidate.read_bytes()
                except OSError:
                    logger.exception("Could not read watched log file: %s", candidate)
                    continue
                digest = hashlib.sha256(content_bytes).hexdigest()
                if existing is not None and existing.digest == digest:
                    continue
                try:
                    content = content_bytes.decode("utf-8-sig")
                    parsed_events = parse_log_content(candidate.name, content)
                except UnicodeDecodeError:
                    error = "The file must use UTF-8 text encoding."
                    parsed_events = None
                except ValueError as parse_error:
                    error = str(parse_error)
                    parsed_events = None
                else:
                    error = None

            if content is None or error is not None:
                if existing is None:
                    existing = WatchedFile(file_path=relative_path, digest=digest, status="error")
                    db.session.add(existing)
                else:
                    existing.digest = digest
                    existing.status = "error"
                db.session.add(
                    AuditLog(
                        action="folder_file_import_failed",
                        detail=f"{relative_path}: {error}"[:250],
                    )
                )
                db.session.commit()
                logger.warning("Could not import watched log file %s: %s", relative_path, error)
                continue

            db.session.add_all(SecurityEvent(**item) for item in parsed_events)
            if existing is None:
                existing = WatchedFile(file_path=relative_path, digest=digest, status="imported")
                db.session.add(existing)
            else:
                existing.digest = digest
                existing.status = "imported"
            db.session.add(
                AuditLog(action="folder_file_imported", detail=relative_path[:250])
            )
            detections = sum(
                item["title"] == "Repeated failed logins" for item in parsed_events
            )
            if detections:
                db.session.add(
                    AuditLog(
                        action="detection_generated",
                        detail=f"{detections} repeated failed login events in {relative_path}"[
                            :250
                        ],
                    )
                )
            db.session.commit()
            imported_count += len(parsed_events)

    return imported_count


def watch_forever(app):
    interval = max(1, int(app.config["LOG_WATCH_INTERVAL"]))
    stable_files = {}
    logger.info(
        "Monitoring %s (recursive=%s) every %s seconds",
        app.config["LOG_WATCH_DIRECTORY"],
        app.config["LOG_WATCH_RECURSIVE"],
        interval,
    )
    while True:
        scan_log_directory(app, stable_files)
        time.sleep(interval)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    watch_forever(create_app())


if __name__ == "__main__":
    main()
