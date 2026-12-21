"""
app/services/evidence_service.py
=================================
Evidence file management service.

Security:
  - Extension whitelist enforced (ALLOWED_EXTENSIONS)
  - Basic content/magic-byte validation for binary & text formats
  - File size limit enforced (MAX_FILE_SIZE = 5 MB)
  - Filename sanitised with werkzeug.utils.secure_filename
  - UUID prefix prevents filename collisions and direct enumeration
  - Canonical path resolution verifies files stay inside the evidence directory
  - Served only to authenticated owners via a route check

Developed by Bhimani Hub.
"""

import uuid
from pathlib import Path

from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "pdf", "txt"}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB

# Simple magic-byte signatures for binary evidence formats
_MAGIC_BYTES = {
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"),
    "pdf": (b"%PDF-",),
}


def _allowed_extension(filename: str) -> bool:
    """Return True if the file extension is in the whitelist."""
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def _validate_content_type(ext: str, content: bytes) -> None:
    """Verify file signature matches its declared extension where feasible."""
    if not content:
        raise ValueError("Uploaded file is empty.")

    if ext in _MAGIC_BYTES:
        signatures = _MAGIC_BYTES[ext]
        if not any(content.startswith(sig) for sig in signatures):
            raise ValueError(
                f"File content does not match the .{ext} format signature."
            )
    elif ext == "txt":
        # Reject null bytes typical of disguised binaries
        if b"\x00" in content[:4096]:
            raise ValueError("Text evidence file contains binary null bytes.")


def get_evidence_dir(app) -> Path:
    """
    Return the evidence storage directory, creating it if necessary.

    Honors app.config['UPLOAD_FOLDER'] so automated tests can isolate uploads
    inside a temporary directory instead of writing to instance/evidence/.
    """
    configured = app.config.get("UPLOAD_FOLDER")
    if configured:
        evidence_dir = Path(configured)
    else:
        evidence_dir = Path(app.instance_path) / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    return evidence_dir.resolve()


def _assert_within_dir(target: Path, base_dir: Path) -> Path:
    """Resolve target and guarantee it resides strictly inside base_dir."""
    resolved_base = base_dir.resolve()
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as exc:
        raise ValueError("Invalid evidence file path (path traversal blocked).") from exc
    return resolved_target


def save_evidence(file, vulnerability_id: int, scan_id, notes: str, user_id: int, app):
    """Validate and save an uploaded file as an Evidence record."""
    from app.extensions import db
    from app.models import Evidence

    if not file or not file.filename:
        raise ValueError("No file provided.")

    original_name = Path(file.filename).name  # strip any client-supplied directory parts
    if not _allowed_extension(original_name):
        raise ValueError(
            f"File type not allowed. Permitted: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
        )

    content = file.read()
    if len(content) > MAX_FILE_SIZE:
        raise ValueError(
            f"File exceeds maximum size of {MAX_FILE_SIZE // (1024 * 1024)} MB."
        )

    ext = original_name.rsplit(".", 1)[1].lower()
    _validate_content_type(ext, content)

    safe_base = secure_filename(original_name.rsplit(".", 1)[0]) or "file"
    unique_name = f"{uuid.uuid4().hex}_{safe_base}.{ext}"

    evidence_dir = get_evidence_dir(app)
    dest_path = _assert_within_dir(evidence_dir / unique_name, evidence_dir)
    dest_path.write_bytes(content)

    # Store relative name safely under evidence/
    upload_path = f"evidence/{unique_name}"

    evidence = Evidence(
        filename=unique_name,
        original_filename=original_name[:255],
        file_type=ext,
        file_size=len(content),
        upload_path=upload_path,
        notes=(notes or "").strip()[:1000],
        vulnerability_id=vulnerability_id,
        scan_id=scan_id,
        uploaded_by=user_id,
    )
    db.session.add(evidence)
    db.session.commit()
    return evidence


def get_evidence_file_path(evidence, app) -> Path:
    """
    Return the validated absolute filesystem path for a stored evidence file.

    Checks the configured evidence directory first (and falls back to
    instance_path/evidence for legacy records), always enforcing path containment.
    """
    evidence_dir = get_evidence_dir(app)
    filename = Path(evidence.filename or Path(evidence.upload_path).name).name
    if not filename or filename in (".", ".."):
        raise ValueError("Invalid evidence filename.")

    candidate = _assert_within_dir(evidence_dir / filename, evidence_dir)
    if candidate.exists():
        return candidate

    # Legacy fallback strictly contained inside instance/evidence/
    legacy_base = (Path(app.instance_path) / "evidence").resolve()
    rel_name = Path(evidence.upload_path).name
    legacy_candidate = _assert_within_dir(legacy_base / rel_name, legacy_base)
    return legacy_candidate
