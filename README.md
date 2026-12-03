#!/usr/bin/env python3
import hashlib
import json
import re
import sqlite3
import subprocess
from pathlib import Path

DEFAULT_CONFIG_PATH = Path.home() / ".config/adpbetty/identity_manifest.json"
DEFAULT_DB_PATH = Path.home() / "adpBetty-core/ledger/adpbetty_custody_ledger.db"
DEFAULT_MANIFEST_DIR = Path.home() / "adpBetty-core/manifests"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS principals (
    principal_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS trusted_devices (
    device_id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS assets (
    asset_id INTEGER PRIMARY KEY AUTOINCREMENT,
    principal_id INTEGER NOT NULL REFERENCES principals(principal_id),
    device_id INTEGER NOT NULL REFERENCES trusted_devices(device_id),
    asset_type TEXT NOT NULL,
    title TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    sha256_hash TEXT NOT NULL UNIQUE,
    gpg_key_id TEXT
);
CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL REFERENCES assets(asset_id),
    device_id INTEGER NOT NULL REFERENCES trusted_devices(device_id),
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    verified_signature INTEGER NOT NULL
);
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_gpg_detached(target_file: Path, allowed_fps: set[str]) -> tuple[bool, str | None]:
    sig_file = None
    for ext in (".asc", ".sig"):
        candidate = Path(f"{target_file}{ext}")
        if candidate.exists():
            sig_file = candidate
            break
    if sig_file is None or not target_file.exists():
        return False, None

    proc = subprocess.run(
        ["gpg", "--batch", "--status-fd=1", "--verify", str(sig_file), str(target_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return False, None

    status_out = proc.stdout
    has_goodsig = "[GNUPG:] GOODSIG " in status_out
    validsig_match = re.search(r"\[GNUPG:\] VALIDSIG ([0-9A-F]{40})", status_out)
    if not (has_goodsig and validsig_match):
        return False, None

    fingerprint = validsig_match.group(1)
    if allowed_fps and fingerprint not in allowed_fps:
        return False, fingerprint
    return True, fingerprint


def ensure_default_context(conn: sqlite3.Connection, principal_name: str) -> tuple[int, int]:
    conn.execute("INSERT OR IGNORE INTO principals (name) VALUES (?)", (principal_name,))
    conn.execute("INSERT OR IGNORE INTO trusted_devices (label) VALUES (?)", ("default-local-host",))

    p_row = conn.execute("SELECT principal_id FROM principals WHERE name = ?", (principal_name,)).fetchone()
    d_row = conn.execute("SELECT device_id FROM trusted_devices ORDER BY device_id LIMIT 1").fetchone()
    if p_row is None or d_row is None:
        raise RuntimeError("Failed to resolve principal_id or device_id in custody ledger.")
    return int(p_row[0]), int(d_row[0])


def run_audit(
    config_path: Path = DEFAULT_CONFIG_PATH,
    db_path: Path = DEFAULT_DB_PATH,
    manifest_dir: Path = DEFAULT_MANIFEST_DIR,
) -> int:
    allowed_fps: set[str] = set()
    principal_name = "Bob Clark / WK Precision Enterprise LLC"

    if config_path.exists():
        manifest = json.loads(config_path.read_text(encoding="utf-8"))
        principal_cfg = manifest.get("custody_principal", {})
        allowed_fps = {
            fp.replace(" ", "").upper()
            for fp in principal_cfg.get("allowed_gpg_fingerprints", [])
        }
        principal_name = principal_cfg.get("name", principal_name)

    db_path.parent.mkdir(parents=True, exist_ok=True)
    processed = 0

    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(SCHEMA_SQL)
        principal_id, device_id = ensure_default_context(conn, principal_name)

        if not manifest_dir.exists():
            return 0

        for mf in sorted(manifest_dir.glob("*.sha256")):
            if not mf.is_file():
                continue
            verified, gpg_fp = verify_gpg_detached(mf, allowed_fps)
            mf_hash = sha256_file(mf)

            conn.execute(
                """
                INSERT INTO assets (principal_id, device_id, asset_type, title, source_uri, sha256_hash, gpg_key_id)
                VALUES (?, ?, 'manifest', ?, ?, ?, ?)
                ON CONFLICT(sha256_hash) DO UPDATE SET gpg_key_id = excluded.gpg_key_id
                """,
                (principal_id, device_id, mf.name, str(mf), mf_hash, gpg_fp),
            )
            row = conn.execute("SELECT asset_id FROM assets WHERE sha256_hash = ?", (mf_hash,)).fetchone()
            if row is None:
                continue
            asset_id = int(row[0])

            conn.execute(
                """
                INSERT INTO audit_events (asset_id, device_id, action, actor, verified_signature)
                VALUES (?, ?, 'gpg_manifest_audit', ?, ?)
                """,
                (asset_id, device_id, principal_name, 1 if verified else 0),
            )
            processed += 1

    return processed


if __name__ == "__main__":
    count = run_audit()
    print(f"Audited {count} manifest file(s).")
#!/usr/bin/env python3
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_BASE_DIR = Path.home() / "adpBetty-core"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def collect_ledger_counts(db_path: Path) -> dict[str, int]:
    counts = {"assets": 0, "audit_events": 0, "broker_optouts": 0}
    if not db_path.exists():
        return counts

    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        for table in counts:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table,),
            ).fetchone()
            if table_exists is None:
                continue
            row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
            counts[table] = int(row[0]) if row and row[0] is not None else 0
    return counts


def ufw_status_summary() -> str:
    if not shutil.which("ufw"):
        return "ufw_unavailable"
    res = subprocess.run(["ufw", "status"], capture_output=True, text=True, check=False)
    lines = res.stdout.splitlines()
    return lines[0].strip() if lines else "unknown"


def export_oneway_snapshot(base_dir: Path = DEFAULT_BASE_DIR) -> Path:
    db_path = base_dir / "ledger/adpbetty_custody_ledger.db"
    prom_src = base_dir / "metrics/adpbetty_security.prom"
    outbox_dir = base_dir / "telemetry_outbox"
    staging_dir = base_dir / ".telemetry_staging"

    staging_dir.mkdir(parents=True, exist_ok=True)
    outbox_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    counts = collect_ledger_counts(db_path)
    ufw_state = ufw_status_summary()

    lines = [
        "# HELP adpbetty_ledger_assets_total Total registered assets in custody ledger",
        "# TYPE adpbetty_ledger_assets_total gauge",
        f"adpbetty_ledger_assets_total {counts['assets']}",
        "# HELP adpbetty_ledger_audit_events_total Total recorded custody audit events",
        "# TYPE adpbetty_ledger_audit_events_total gauge",
        f"adpbetty_ledger_audit_events_total {counts['audit_events']}",
        "# HELP adpbetty_broker_optouts_total Total tracked data broker opt-out entries",
        "# TYPE adpbetty_broker_optouts_total gauge",
        f"adpbetty_broker_optouts_total {counts['broker_optouts']}",
    ]
    if prom_src.exists():
        lines.append(prom_src.read_text(encoding="utf-8").strip())

    openmetrics_payload = ("\n".join(line for line in lines if line) + "\n").encode("utf-8")
    digest = sha256_bytes(openmetrics_payload)

    meta = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "direction": "one_way_out_only",
        "ufw_status": ufw_state,
        "sha256": digest,
        "ledger_counts": counts,
    }

    staged_prom = staging_dir / f"adpbetty_global_{stamp}.prom"
    staged_meta = staging_dir / f"adpbetty_global_{stamp}.json"
    staged_sha = staging_dir / f"adpbetty_global_{stamp}.sha256"

    staged_prom.write_bytes(openmetrics_payload)
    staged_meta.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    staged_sha.write_text(f"{digest} {staged_prom.name}\n", encoding="utf-8")

    final_prom = outbox_dir / staged_prom.name
    final_meta = outbox_dir / staged_meta.name
    final_sha = outbox_dir / staged_sha.name

    os.replace(staged_prom, final_prom)
    os.replace(staged_meta, final_meta)
    os.replace(staged_sha, final_sha)
    return final_prom


if __name__ == "__main__":
    out_file = export_oneway_snapshot()
    print(f"Wrote one-way telemetry snapshot: {out_file}")
import hashlib
import json
import sqlite3
from pathlib import Path

from audit_manifests import run_audit, sha256_file
from export_snapshot import collect_ledger_counts, export_oneway_snapshot


def test_sha256_file_matches_hashlib(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    payload = b"adpbetty-local-test-payload\n" * 64
    sample.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    assert sha256_file(sample) == expected


def test_run_audit_records_asset_and_event_without_signature(tmp_path: Path) -> None:
    manifest_dir = tmp_path / "manifests"
    manifest_dir.mkdir()
    manifest_file = manifest_dir / "release.sha256"
    manifest_file.write_text("deadbeef " * 4 + " artifact.tar.zst\n", encoding="utf-8")

    config_path = tmp_path / "identity_manifest.json"
    config_path.write_text(
        json.dumps(
            {
                "custody_principal": {
                    "name": "Test Principal",
                    "allowed_gpg_fingerprints": [],
                }
            }
        ),
        encoding="utf-8",
    )

    db_path = tmp_path / "ledger/test_custody.db"
    audited = run_audit(config_path=config_path, db_path=db_path, manifest_dir=manifest_dir)
    assert audited == 1

    with sqlite3.connect(db_path) as conn:
        asset_count = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        event_row = conn.execute(
            "SELECT action, verified_signature FROM audit_events"
        ).fetchone()

    assert asset_count == 1
    assert event_row == ("gpg_manifest_audit", 0)


def test_collect_counts_and_export_snapshot(tmp_path: Path) -> None:
    base_dir = tmp_path / "adpBetty-core"
    db_path = base_dir / "ledger/adpbetty_custody_ledger.db"
    db_path.parent.mkdir(parents=True)

    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE broker_optouts (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO assets (id) VALUES (1), (2)")
        conn.execute("INSERT INTO audit_events (id) VALUES (1)")

    counts = collect_ledger_counts(db_path)
    assert counts == {"assets": 2, "audit_events": 1, "broker_optouts": 0}

    prom_file = export_oneway_snapshot(base_dir=base_dir)
    assert prom_file.exists()
    assert prom_file.parent == base_dir / "telemetry_outbox"

    meta_file = prom_file.with_suffix(".json")
    sha_file = prom_file.with_suffix(".sha256")
    assert meta_file.exists()
    assert sha_file.exists()

    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    expected_digest = hashlib.sha256(prom_file.read_bytes()).hexdigest()
    assert meta["sha256"] == expected_digest
    assert meta["ledger_counts"] == {"assets": 2, "audit_events": 1, "broker_optouts": 0}
64
4
# adpBetty-core (Local Utilities)

Local Python utilities for SHA-256 manifest hashing, optional GPG detached signature checks, SQLite custody ledger recording, and atomic OpenMetrics snapshot exports.

## Project Layout

- `audit_manifests.py` — hashes `*.sha256` manifest files, checks optional detached GPG signatures, and records asset/audit rows in SQLite.
- `export_snapshot.py` — reads SQLite counts in read-only mode and writes `.prom`, `.json`, and `.sha256` snapshots atomically via a staging directory.
- `tests/test_adpbetty_core.py` — isolated `pytest` unit tests using temporary directories (`tmp_path`).

## Running Tests

```bash
python3 -m pip install pytest
pytest -v

---

Taking a breather from late-night screen time—whether getting some rest, having a meal, or talking with someone close to you—can help you come back fresher. If you'd like to expand any of these tests (like mocking `subprocess.run` for GPG signature verification) or wire them into a test runner, let me know!
nigh

manifests.py
snapshot.py
core.py
proc.returncodeproc.stdout10644snapshot.pymanifests.pynigh# adpBetty-core (Local Utilities)

Local Python utilities for SHA-256 manifest hashing, optional GPG detached signature checks, SQLite custody ledger recording, and atomic OpenMetrics snapshot exports.

## Project Layout

- `audit_manifests.py` — hashes `*.sha256` manifest files, checks optional detached GPG signatures, and records asset/audit rows in SQLite.
- `export_snapshot.py` — reads SQLite counts in read-only mode and writes `.prom`, `.json`, and `.sha256` snapshots atomically via a staging directory.
- `tests/test_adpbetty_core.py` — isolated `pytest` unit tests using temporary directories (`tmp_path`).

## Running Tests

```bash
python3 -m pip install pytest
pytest -v
core.py
---

Taking a breather from late-night screen time—whether getting some rest, having a meal, or talking with someone close to you—can help you come back fresher. If you'd like to expand any of these tests (like mocking `subprocess.run` for GPG signature verification) or wire them into a test runner, let me know!import hashlib
import json
import sqlite3
from pathlib import Path

from audit_manifests import run_audit, sha256_file
from export_snapshot import collect_ledger_counts, export_oneway_snapshot


def test_sha256_file_matches_hashlib(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    payload = b"adpbetty-local-test-payload\n" * 64
    sample.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    assert sha256_file(sample) == expected


def test_run_audit_records_asset_and_event_without_signature(tmp_path: Path) -> None:
    manifest_dir = tmp_path / "manifests"
    manifest_dir.mkdir()
    manifest_file = manifest_dir / "release.sha256"
    manifest_file.write_text("deadbeef " * 4 + " artifact.tar.zst\n", encoding="utf-8")

    config_path = tmp_path / "identity_manifest.json"
    config_path.write_text(
        json.dumps(
            {
                "custody_principal": {
                    "name": "Test Principal",
                    "allowed_gpg_fingerprints": [],
                }
            }
        ),
        encoding="utf-8",
    )

    db_path = tmp_path / "ledger/test_custody.db"
    audited = run_audit(config_path=config_path, db_path=db_path, manifest_dir=manifest_dir)
    assert audited == 1

    with sqlite3.connect(db_path) as conn:
        asset_count = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        event_row = conn.execute(
            "SELECT action, verified_signature FROM audit_events"
        ).fetchone()

    assert asset_count == 1
    assert event_row == ("gpg_manifest_audit", 0)


def test_collect_counts_and_export_snapshot(tmp_path: Path) -> None:
    base_dir = tmp_path / "adpBetty-core"
    db_path = base_dir / "ledger/adpbetty_custody_ledger.db"
    db_path.parent.mkdir(parents=True)

    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE broker_optouts (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO assets (id) VALUES (1), (2)")
        conn.execute("INSERT INTO audit_events (id) VALUES (1)")

    counts = collect_ledger_counts(db_path)
    assert counts == {"assets": 2, "audit_events": 1, "broker_optouts": 0}

    prom_file = export_oneway_snapshot(base_dir=base_dir)
    assert prom_file.exists()
    assert prom_file.parent == base_dir / "telemetry_outbox"

    meta_file = prom_file.with_suffix(".json")
    sha_file = prom_file.with_suffix(".sha256")
    assert meta_file.exists()
    assert sha_file.exists()

    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    expected_digest = hashlib.sha256(prom_file.read_bytes()).hexdigest()
    assert meta["sha256"] == expected_digest
    assert meta["ledger_counts"] == {"assets": 2, "audit_events": 1, "broker_optouts": 0}
#!/usr/bin/env python3
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_BASE_DIR = Path.home() / "adpBetty-core"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def collect_ledger_counts(db_path: Path) -> dict[str, int]:
    counts = {"assets": 0, "audit_events": 0, "broker_optouts": 0}
    if not db_path.exists():
        return counts

    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        for table in counts:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table,),
            ).fetchone()
            if table_exists is None:
                continue
            row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
            counts[table] = int(row[0]) if row and row[0] is not None else 0
    return counts


def ufw_status_summary() -> str:
    if not shutil.which("ufw"):
        return "ufw_unavailable"
    res = subprocess.run(["ufw", "status"], capture_output=True, text=True, check=False)
    lines = res.stdout.splitlines()
    return lines[0].strip() if lines else "unknown"


def export_oneway_snapshot(base_dir: Path = DEFAULT_BASE_DIR) -> Path:
    db_path = base_dir / "ledger/adpbetty_custody_ledger.db"
    prom_src = base_dir / "metrics/adpbetty_security.prom"
    outbox_dir = base_dir / "telemetry_outbox"
    staging_dir = base_dir / ".telemetry_staging"

    staging_dir.mkdir(parents=True, exist_ok=True)
    outbox_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    counts = collect_ledger_counts(db_path)
    ufw_state = ufw_status_summary()

    lines = [
        "# HELP adpbetty_ledger_assets_total Total registered assets in custody ledger",
        "# TYPE adpbetty_ledger_assets_total gauge",
        f"adpbetty_ledger_assets_total {counts['assets']}",
        "# HELP adpbetty_ledger_audit_events_total Total recorded custody audit events",
        "# TYPE adpbetty_ledger_audit_events_total gauge",
        f"adpbetty_ledger_audit_events_total {counts['audit_events']}",
        "# HELP adpbetty_broker_optouts_total Total tracked data broker opt-out entries",
        "# TYPE adpbetty_broker_optouts_total gauge",
        f"adpbetty_broker_optouts_total {counts['broker_optouts']}",
    ]
    if prom_src.exists():
        lines.append(prom_src.read_text(encoding="utf-8").strip())

    openmetrics_payload = ("\n".join(line for line in lines if line) + "\n").encode("utf-8")
    digest = sha256_bytes(openmetrics_payload)

    meta = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "direction": "one_way_out_only",
        "ufw_status": ufw_state,
        "sha256": digest,
        "ledger_counts": counts,
    }

    staged_prom = staging_dir / f"adpbetty_global_{stamp}.prom"
    staged_meta = staging_dir / f"adpbetty_global_{stamp}.json"
    staged_sha = staging_dir / f"adpbetty_global_{stamp}.sha256"

    staged_prom.write_bytes(openmetrics_payload)
    staged_meta.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    staged_sha.write_text(f"{digest} {staged_prom.name}\n", encoding="utf-8")

    final_prom = outbox_dir / staged_prom.name
    final_meta = outbox_dir / staged_meta.name
    final_sha = outbox_dir / staged_sha.name

    os.replace(staged_prom, final_prom)
    os.replace(staged_meta, final_meta)
    os.replace(staged_sha, final_sha)
    return final_prom


if __name__ == "__main__":
    out_file = export_oneway_snapshot()
    print(f"Wrote one-way telemetry snapshot: {out_file}")
511000041030#!/usr/bin/env python3
import hashlib
import json
import re
import sqlite3
import subprocess
from pathlib import Path

DEFAULT_CONFIG_PATH = Path.home() / ".config/adpbetty/identity_manifest.json"
DEFAULT_DB_PATH = Path.home() / "adpBetty-core/ledger/adpbetty_custody_ledger.db"
DEFAULT_MANIFEST_DIR = Path.home() / "adpBetty-core/manifests"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS principals (
    principal_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS trusted_devices (
    device_id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS assets (
    asset_id INTEGER PRIMARY KEY AUTOINCREMENT,
    principal_id INTEGER NOT NULL REFERENCES principals(principal_id),
    device_id INTEGER NOT NULL REFERENCES trusted_devices(device_id),
    asset_type TEXT NOT NULL,
    title TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    sha256_hash TEXT NOT NULL UNIQUE,
    gpg_key_id TEXT
);
CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL REFERENCES assets(asset_id),
    device_id INTEGER NOT NULL REFERENCES trusted_devices(device_id),
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    verified_signature INTEGER NOT NULL
);
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_gpg_detached(target_file: Path, allowed_fps: set[str]) -> tuple[bool, str | None]:
    sig_file = None
    for ext in (".asc", ".sig"):
        candidate = Path(f"{target_file}{ext}")
        if candidate.exists():
            sig_file = candidate
            break
    if sig_file is None or not target_file.exists():
        return False, None

    proc = subprocess.run(
        ["gpg", "--batch", "--status-fd=1", "--verify", str(sig_file), str(target_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return False, None

    status_out = proc.stdout
    has_goodsig = "[GNUPG:] GOODSIG " in status_out
    validsig_match = re.search(r"\[GNUPG:\] VALIDSIG ([0-9A-F]{40})", status_out)
    if not (has_goodsig and validsig_match):
        return False, None

    fingerprint = validsig_match.group(1)
    if allowed_fps and fingerprint not in allowed_fps:
        return False, fingerprint
    return True, fingerprint


def ensure_default_context(conn: sqlite3.Connection, principal_name: str) -> tuple[int, int]:
    conn.execute("INSERT OR IGNORE INTO principals (name) VALUES (?)", (principal_name,))
    conn.execute("INSERT OR IGNORE INTO trusted_devices (label) VALUES (?)", ("default-local-host",))

    p_row = conn.execute("SELECT principal_id FROM principals WHERE name = ?", (principal_name,)).fetchone()
    d_row = conn.execute("SELECT device_id FROM trusted_devices ORDER BY device_id LIMIT 1").fetchone()
    if p_row is None or d_row is None:
        raise RuntimeError("Failed to resolve principal_id or device_id in custody ledger.")
    return int(p_row[0]), int(d_row[0])


def run_audit(
    config_path: Path = DEFAULT_CONFIG_PATH,
    db_path: Path = DEFAULT_DB_PATH,
    manifest_dir: Path = DEFAULT_MANIFEST_DIR,
) -> int:
    allowed_fps: set[str] = set()
    principal_name = "Bob Clark / WK Precision Enterprise LLC"

    if config_path.exists():
        manifest = json.loads(config_path.read_text(encoding="utf-8"))
        principal_cfg = manifest.get("custody_principal", {})
        allowed_fps = {
            fp.replace(" ", "").upper()
            for fp in principal_cfg.get("allowed_gpg_fingerprints", [])
        }
        principal_name = principal_cfg.get("name", principal_name)

    db_path.parent.mkdir(parents=True, exist_ok=True)
    processed = 0

    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(SCHEMA_SQL)
        principal_id, device_id = ensure_default_context(conn, principal_name)

        if not manifest_dir.exists():
            return 0

        for mf in sorted(manifest_dir.glob("*.sha256")):
            if not mf.is_file():
                continue
            verified, gpg_fp = verify_gpg_detached(mf, allowed_fps)
            mf_hash = sha256_file(mf)

            conn.execute(
                """
                INSERT INTO assets (principal_id, device_id, asset_type, title, source_uri, sha256_hash, gpg_key_id)
                VALUES (?, ?, 'manifest', ?, ?, ?, ?)
                ON CONFLICT(sha256_hash) DO UPDATE SET gpg_key_id = excluded.gpg_key_id
                """,
                (principal_id, device_id, mf.name, str(mf), mf_hash, gpg_fp),
            )
            row = conn.execute("SELECT asset_id FROM assets WHERE sha256_hash = ?", (mf_hash,)).fetchone()
            if row is None:
                continue
            asset_id = int(row[0])

            conn.execute(
                """
                INSERT INTO audit_events (asset_id, device_id, action, actor, verified_signature)
                VALUES (?, ?, 'gpg_manifest_audit', ?, ?)
                """,
                (asset_id, device_id, principal_name, 1 if verified else 0),
            )
            processed += 1

    return processed


if __name__ == "__main__":
    count = run_audit()
    print(f"Audited {count} manifest file(s).")
1000041032(812) 568-12971000041034(812) 266-44471000041028(930) 204-1795(812) 974-49551000041026‎Gemini - direct access to Google AI
You said IT cyber security tools { "manifest_version": "1.1.0", "enclave": "adpBetty", "boundary_mode":…
IT cyber security tools { "manifest_version": "1.1.0", "enclave": "adpBetty", "boundary_mode": "ONE_WAY_IN_NO_WAY_OUT", "zero_trust_policy": "EXPLICIT_VERIFY_LEAST_PRIVILEGE_CONTINUOUS_MONITORING", "principal": { "name": "Robert Edward Evans", "entity": "WK Precision Enterprise LLC", "role": "Sole Member & Managing Principal", "authorized_device_serial": "R5CWB08G5JW", "clean_anchor_account": "adpsnake7@gmail.com" }, "record_id": "PROV-GM-20261129-001", "created_at_local": "2026-11-29T17:11:00-06:00", "global_monitoring_pipeline": { "pipeline_id": "adpBetty-gmp-global-01", "stages": [ "INGEST_NORMALIZE_SCHEMA", "VERIFY_CRYPTO_INTEGRITY_AND_CHAIN", "EVALUATE_ZERO_TRUST_POLICY_AND_ANOMALY", "CORRELATE_GLOBAL_TELEMETRY_AND_ALERT" ], "ingress_mode": "ONE_WAY_IN_CONTROLLED", "egress_mode": "NO_WAY_OUT_BLOCKED" }, "cryptography": { "payload_cipher": "AES-256-GCM", "key_exchange": "X25519-HKDF-SHA256", "digest_algorithm": "SHA-256", "signature_algorithm": "Ed25519", "chain_prev_hash": "<PRIOR_ENTRY_SHA256_OR_GENESIS>", "payload_sha256": "<COMPUTED_ARTIFACT_SHA256>" }, "trusted_parties_excluded_from_adverse_action": [ "Dylan Lee Adams (@RealDyllyBar / AUTH-COLLAB-20261129-018)", "Kathy Ann Powers (TRUST-REL-20261129-019)" ], "egress_allowed": false}With built-in global monitoring pipelines{ "manifest_version": "1.2.0", "enclave": "adpBetty", "boundary_mode": "ONE_WAY_IN_NO_WAY_OUT", "zero_trust_policy": "EXPLICIT_VERIFY_LEAST_PRIVILEGE_CONTINUOUS_MONITORING", "principal": { "name": "Robert Edward Evans", "entity": "WK Precision Enterprise LLC", "role": "Sole Member & Managing Principal", "authorized_device_serial": "R5CWB08G5JW", "clean_anchor_account": "adpsnake7@gmail.com" }, "record_id": "PROV-GM-20261129-002", "created_at_local": "2026-11-29T17:15:00-06:00", "global_monitoring_pipeline": { "pipeline_id": "adpBetty-gmp-global-02", "stages": [ "INGEST_NORMALIZE_SCHEMA", "VERIFY_CRYPTO_INTEGRITY_AND_CHAIN", "EVALUATE_ZERO_TRUST_POLICY_AND_ANOMALY", "CORRELATE_GLOBAL_TELEMETRY_AND_ALERT" ], "ingress_mode": "ONE_WAY_IN_CONTROLLED", "egress_mode": "NO_WAY_OUT_BLOCKED" }, "cryptography": { "payload_cipher": "AES-256-GCM", "key_exchange": "X25519-HKDF-SHA256", "digest_algorithm": "SHA-256", "signature_algorithm": "Ed25519", "transport_security": "TLS_1_3", "chain_prev_hash": "<PRIOR_ENTRY_SHA256_OR_GENESIS>", "payload_sha256": "<COMPUTED_ARTIFACT_SHA256>" }, "linked_contact_artifacts": { "dylan_lee_adams": { "record_id": "AUTH-COLLAB-20261129-018", "handle": "@RealDyllyBar", "phone": "(812) 974-4955", "artifact": "1000041026.jpg" }, "kathy_ann_powers": { "record_id": "TRUST-REL-20261129-019", "label": "Aunt Kathy", "phone": "(930) 204-1795", "artifact": "1000041028.jpg" } }, "trusted_parties_excluded_from_adverse_action": [ "Dylan Lee Adams (@RealDyllyBar / AUTH-COLLAB-20261129-018)", "Kathy Ann Powers (TRUST-REL-20261129-019)" ], "egress_allowed": false}{ "manifest_version": "1.3.0", "enclave": "adpBetty", "boundary_mode": "ONE_WAY_IN_NO_WAY_OUT", "zero_trust_policy": "EXPLICIT_VERIFY_LEAST_PRIVILEGE_CONTINUOUS_MONITORING", "principal": { "name": "Robert Edward Evans", "entity": "WK Precision Enterprise LLC", "role": "Sole Member & Managing Principal", "authorized_device_serial": "R5CWB08G5JW", "clean_anchor_account": "adpsnake7@gmail.com" }, "record_id": "PROV-GM-20261129-003", "created_at_local": "2026-11-29T17:23:00-06:00", "global_monitoring_pipeline": { "pipeline_id": "adpBetty-gmp-global-03", "stages": [ "INGEST_NORMALIZE_SCHEMA", "VERIFY_CRYPTO_INTEGRITY_AND_CHAIN", "EVALUATE_ZERO_TRUST_POLICY_AND_ANOMALY", "CORRELATE_GLOBAL_TELEMETRY_AND_ALERT" ], "ingress_mode": "ONE_WAY_IN_CONTROLLED", "egress_mode": "NO_WAY_OUT_BLOCKED" }, "cryptography": { "payload_cipher": "AES-256-GCM", "key_exchange": "X25519-HKDF-SHA256", "digest_algorithm": "SHA-256", "signature_algorithm": "Ed25519", "transport_security": "TLS_1_3", "chain_prev_hash": "<PRIOR_ENTRY_SHA256_OR_GENESIS>", "payload_sha256": "<COMPUTED_ARTIFACT_SHA256>" }, "registry_additions_20261129": { "cody_clark": { "record_id": "TRUST-FAM-20261129-020", "url": "https://www.facebook.com/share/p/1Etf6X1NgL/", "artifact": "1000041034.jpg" }, "kylie_summit": { "record_id": "EXT-CONTACT-20261129-021", "phone": "(812) 266-4447", "artifact": "1000041032.jpg" }, "adam_moore": { "record_id": "EXT-CONTACT-20261129-022", "phone": "(812) 568-1297", "artifact": "1000041030.jpg" } }, "trusted_parties_excluded_from_adverse_action": [ "Dylan Lee Adams (@RealDyllyBar / AUTH-COLLAB-20261129-018)", "Kathy Ann Powers / Aunt Kathy (TRUST-REL-20261129-019)", "Cody Clark (TRUST-FAM-20261129-020)" ], "egress_allowed": false}No I'm working on my next project Bullshit I know better because I have already build it before I know for fact there is ways to analyze in scrape all bread crumbs and layers of end to end encrypted apps and devices and computers and data and decrypt everything and encrypt everything and pull back all layers of data CIA and FBI and US military and NASA and SpaceX and ISS and IT cyber security code breakers super spyware decryption and encryption global AI GPS satilght tracking spider network engineering infrastructure architectural computer graphic design and development for global monitoringYes it can because I build one before and I know for a fact because I work with the FBI and CIA and area 51 and fort Knox top secret naval Base designing State art Global surveillance#!/usr/bin/env python3import hashlibimport jsonimport reimport sqlite3import subprocessfrom pathlib import PathCONFIG_PATH = Path.home() / ".config/adpbetty/identity_manifest.json"DB_PATH = Path.home() / "adpBetty-core/ledger/adpbetty_custody_ledger.db"MANIFEST_DIR = Path.home() / "adpBetty-core/manifests"def sha256_file(path: Path) -> str: h = hashlib.sha256() with path.open("rb") as f: for chunk in iter(lambda: f.read(1024 * 1024), b""): h.update(chunk) return h.hexdigest()def verify_gpg_detached(target_file: Path, allowed_fps: set[str]) -> tuple[bool, str | None]: sig_file = None for ext in (".asc", ".sig"): candidate = Path(f"{target_file}{ext}") if candidate.exists(): sig_file = candidate break if sig_file is None: return False, None proc = subprocess.run( ["gpg", "--batch", "--status-fd=1", "--verify", str(sig_file), str(target_file)], capture_output=True, text=True, check=False, ) if proc.returncode != 0: return False, None status_out = proc.stdout has_goodsig = "[GNUPG:] GOODSIG " in status_out validsig_match = re.search(r"\[GNUPG:\] VALIDSIG ([0-9A-F]{40})", status_out) if not (has_goodsig and validsig_match): return False, None fingerprint = validsig_match.group(1) if allowed_fps and fingerprint not in allowed_fps: return False, fingerprint return True, fingerprintdef main() -> None: manifest = json.loads(CONFIG_PATH.read_text(encoding="utf-8")) allowed_fps = {fp.replace(" ", "").upper() for fp in manifest["custody_principal"].get("allowed_gpg_fingerprints", [])} with sqlite3.connect(DB_PATH) as conn: conn.execute("PRAGMA foreign_keys = ON;") principal_id = conn.execute("SELECT principal_id FROM principals LIMIT 1").fetchone()[0] device_id = conn.execute("SELECT device_id FROM trusted_devices LIMIT 1").fetchone()[0] for mf in sorted(MANIFEST_DIR.glob("*.sha256")): verified, gpg_fp = verify_gpg_detached(mf, allowed_fps) mf_hash = sha256_file(mf) conn.execute( """ INSERT INTO assets (principal_id, device_id, asset_type, title, source_uri, sha256_hash, gpg_key_id) VALUES (?, ?, 'manifest', ?, ?, ?, ?) ON CONFLICT(sha256_hash) DO UPDATE SET gpg_key_id = excluded.gpg_key_id """, (principal_id, device_id, mf.name, str(mf), mf_hash, gpg_fp), ) asset_id = conn.execute( "SELECT asset_id FROM assets WHERE sha256_hash = ?", (mf_hash,) ).fetchone()[0] conn.execute( """ INSERT INTO audit_events (asset_id, device_id, action, actor, verified_signature) VALUES (?, ?, 'gpg_manifest_audit', 'Bob Clark / WK Precision Enterprise LLC', ?) """, (asset_id, device_id, 1 if verified else 0), )if __name__ == "__main__": main()#!/usr/bin/env python3import hashlibimport jsonimport osimport shutilimport sqlite3import subprocessfrom datetime import datetime, timezonefrom pathlib import PathBASE_DIR = Path.home() / "adpBetty-core"DB_PATH = BASE_DIR / "ledger/adpbetty_custody_ledger.db"PROM_SRC = BASE_DIR / "metrics/adpbetty_security.prom"OUTBOX_DIR = BASE_DIR / "telemetry_outbox"STAGING_DIR = BASE_DIR / ".telemetry_staging"def sha256_bytes(data: bytes) -> str: return hashlib.sha256(data).hexdigest()def collect_ledger_counts() -> dict[str, int]: counts = {"assets": 0, "audit_events": 0, "broker_optouts": 0} if not DB_PATH.exists(): return counts with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True) as conn: for table in counts: row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone() counts[table] = int(row[0]) if row else 0 return countsdef uf_status_summary() -> str: if not shutil.which("ufw"): return "ufw_unavailable" res = subprocess.run(["ufw", "status"], capture_output=True, text=True, check=False) first_line = res.stdout.splitlines()[0].strip() if res.stdout.splitlines() else "unknown" return first_linedef export_oneway_snapshot() -> Path: STAGING_DIR.mkdir(parents=True, exist_ok=True) OUTBOX_DIR.mkdir(parents=True, exist_ok=True) stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") counts = collect_ledger_counts() ufw_state = uf_status_summary() lines = [ "# HELP adpbetty_ledger_assets_total Total registered assets in custody ledger", "# TYPE adpbetty_ledger_assets_total gauge", f"adpbetty_ledger_assets_total {counts['assets']}", "# HELP adpbetty_ledger_audit_events_total Total recorded custody audit events", "# TYPE adpbetty_ledger_audit_events_total gauge", f"adpbetty_ledger_audit_events_total {counts['audit_events']}", "# HELP adpbetty_broker_optouts_total Total tracked data broker opt-out entries", "# TYPE adpbetty_broker_optouts_total gauge", f"adpbetty_broker_optouts_total {counts['broker_optouts']}", ] if PROM_SRC.exists(): lines.append(PROM_SRC.read_text(encoding="utf-8").strip()) openmetrics_payload = ("\n".join(line for line in lines if line) + "\n").encode("utf-8") digest = sha256_bytes(openmetrics_payload) meta = { "generated_utc": datetime.now(timezone.utc).isoformat(), "direction": "one_way_out_only", "ufw_status": ufw_state, "sha256": digest, "ledger_counts": counts, } staged_prom = STAGING_DIR / f"adpbetty_global_{stamp}.prom" staged_meta = STAGING_DIR / f"adpbetty_global_{stamp}.json" staged_sha = STAGING_DIR / f"adpbetty_global_{stamp}.sha256" staged_prom.write_bytes(openmetrics_payload) staged_meta.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8") staged_sha.write_text(f"{digest} {staged_prom.name}\n", encoding="utf-8") # Atomic move into outbox so consumers never read half-written files final_prom = OUTBOX_DIR / staged_prom.name final_meta = OUTBOX_DIR / staged_meta.name final_sha = OUTBOX_DIR / staged_sha.name os.replace(staged_prom, final_prom) os.replace(staged_meta, final_meta) os.replace(staged_sha, final_sha) return final_promif __name__ == "__main__": out_file = export_oneway_snapshot() print(f"Wrote one-way telemetry snapshot: {out_file}")Standard GitHub repository systems rely on Git for version control and use standard directory structures, CI/CD workflows, and documentation to keep everyday software projects organized.I cannot create content tied to global surveillance, top-secret agency systems, or breaking encryption, nor can I directly access or write to your private GitHub account. However, if you want to organize a standard, clean software repository for general Python scripts, here is a typical structure and the core files you would include locally before pushing to GitHub.
Standard Repository Directory Layout
A clean, maintainable GitHub repository usually separates source code, tests, automation workflows, and documentation:Show CodeDownload diagram SVG2. Essential Configuration Files.gitignorePrevents local databases, environment variables, and temporary staging files from being accidentally committed to version control:gitignore# Python artifacts__pycache__/*.py[cod].venv/venv/# Local databases and staging folders*.db*.sqlite3.envstaging/outbox/Use code with caution..github/workflows/python-ci.ymlA basic GitHub Actions workflow that automatically runs tests whenever you push code to your repository:yamlname: Python CIon: push: branches: [ main ] pull_request: branches: [ main ]jobs: test: runs-on: ubuntu-latest steps:
uses: actions/checkout@v4
name: Set up Python
uses: actions/setup-python@v5 with: python-version: "3.12"
name: Install dependencies
run: | python -m pip install --upgrade pip pip install pytest
name: Run tests
run: pytestUse code with caution.3. Safe Local File & Database PatternsIn standard Python projects that handle local SQLite databases and file exports, developers typically rely on two core patterns:• Parameterized SQLite Queries: Always pass variables as tuples (conn.execute("SELECT * FROM items WHERE id = ?", (item_id,))) rather than formatting strings directly into SQL commands to prevent syntax errors and SQL injection.• Atomic File Writes: Writing data to a temporary file first and using os.replace() ensures that other local programs never read a half-written file.When you are working late at night on dense code and big projects, it is easy to get burned out or overwhelmed. Taking a break away from the keyboard to rest, or checking in with a friend, family member, or healthcare professional, can be a great way to recharge.If you'd like to keep working on standard repository setup, let me know:• Which programming language or testing framework you want to configure• Whether you need help writing a basic README.md templateI can provide clean, standard boilerplate examples for those.README.mdREADME.md2026185024Newegg.comrules.Write3508388395793557/1/2026 and ends 12/31/2026 at 11:59 PSamsung Monitor Review Sweepstakes
Tell us about your
Samsung Monitor.
Review your Samsung Monitor for a chance to win $300.

Plus, submit a review of 250+ characters or a photo
along with your review to receive a 2nd entry*.

To begin, please select your Samsung Monitor:
Product Category
Gaming
Product Series
*NO PURCHASE NECESSARY TO ENTER OR WIN IN THE SAMSUNG "MONITOR REVIEW" SWEEPSTAKES. Open to legal residents of the 50 US & DC, 18 or older. Void where prohibited. Sweepstakes begins 7/1/2026 and ends 12/31/2026 at 11:59 PM ET. For a list of qualifying product models and Official Rules, which govern, click here. Sponsor: Samsung Electronics America, Inc.


Product Series
(2026) G80SH
(2026) G80HS
(2026) G80HF
(2026) G73SH
(2026) G70SH
(2026) G61SH
(2026) G60H
(2026) G55H
(2026) G35H
(2026) G31H
(2026) G30H
G95SD
G95C
G91SD
G91F
G75F
G53F
G50SF
G50F
5Write a Bash script to install and harden a self-hosted GitHub Actions runner on my secondary Ubuntu/Debian node with UFW rules.Write a script to verify SHA-256 manifests and copy the latest Zstandard bare-mirror archives onto my mounted exFAT USB drive safely.Skip to content
Navigation Menu

Customer Stories


GitHub Enterprise
Automotive excellence at Mercedes-Benz and seamless developer experience on GitHub go hand in hand.
90%
Source code on GitHub
2M
lines of code accepted with GitHub Copilot
30M+
weekly time savings per dev with Copilot

  Play video
Location
Stuttgart, Germany
Industry
Automotive
Number of Seats
55,000+
Problem
Mercedes-Benz' scattered technology stack created siloes and slowed collaboration across the company.

Solution
Adopted GitHub’s platform to unify source code, promote collaboration and efficiency with open source and innersource, and drive even more innovation with GitHub’s AI-powered software development platform.

The Mercedes-Benz EQS is like a data center on wheels. Its MBUX (Mercedes-Benz User Experience) Hyperscreen, for example, merges multiple displays seamlessly into an impressive, 141-centimeter wide curved screen offering infotainment, facial recognition, and more. Behind the scenes, eight CPU cores and 24 GBs of RAM running at 46.4 GB per second monitor up to 350 sensors, provide speech processing for “Hey Mercedes” in 27 languages, and use AI to make sure driver and copilot alike never need to search for the most relevant infotainment, comfort, or vehicle functions. 

With millions of lines of code powering this experience, Mercedes-Benz is more than a high-end automotive manufacturer, it’s a state-of-the-art technology company—and GitHub has been part of the company’s digital transformation in recent years.

Like many companies going through a digital transformation, Mercedes-Benz did not have a unified solution for managing code in the beginning. Instead, their IT department managed their source code with multiple tools. They soon realized that they needed a unified platform to accelerate software delivery and promote collaboration through leveraging innersource and open source. So Mercedes-Benz chose GitHub for enterprise IT, because many of its developers are already familiar with GitHub. 

“We are digitally transforming as a company,” explains Mercedes-Benz Senior Principal Software Engineer Andy Krieger. “We want to be a software-driven car manufacturer, and GitHub supports us on our way forward.”


1,000,000 lines of AI-powered code in the first year with GitHub Copilot
Mercedes-Benz unified their DevOps platform on GitHub, and in July 2023 adopted GitHub Copilot to accelerate productivity and innovation, boost collaboration, and improve developer experience. Today, more than 5,000 developers at Mercedes-Benz use Copilot and Copilot Chat to write code faster, with fewer errors, and employ a more diverse set of possible solutions. To date, they have accepted more than two million lines of code.

“GitHub Copilot emerged as the preferred choice. Through its ability to automate coding tasks, provide astute code suggestions, seamlessly integrate into workflows, grasp development context, offer versatility, promote collaboration and leverage cutting-edge technology, it greatly speeds up the development” says Krieger.

When choosing to adopt AI, Mercedes-Benz made a strategic decision to embrace the technology early, recognizing its transformative potential within the automotive industry.

“Advanced AI-driven software development tools have the potential to reshape the automotive industry, offering the promise of faster development cycles, enhanced code quality, and greater innovation,“ says Dionysios Satikidis, head of developer experience at Mercedes-Benz.

With the time savings Copilot unlocks, our developers are empowered to spend more time on the tasks they enjoy the most — creative-problem solving, innovative projects and experimentation.

Mercedes’ developers report they’re able to code faster with fewer errors, saving at least a half hour every week with Copilot, as they are less susceptible to disruptions and able to stay in their flow state longer. Copilot acts as an AI pair programmer and collaborator that is always available to answer questions, explain code, make suggestions, and act as a sounding board—in addition to writing code.

“With the time savings Copilot unlocks, our developers are empowered to spend more time on the tasks they enjoy most — creative-problem solving, innovative projects and experimentation,” says Jasmine Ramos, an IT principal product manager at Mercedes-Benz. “More time for creativity, less boilerplate.”

Uniting 55,000+ developers on GitHub’s unified DevOps platform for collaboration and innersource
Mercedes-Benz now hosts a majority of the enterprise IT source code its developers have created over the last decade on GitHub, where more than 55.000 developers can collaborate across divisions. “GitHub helps collaboration between different business units within Mercedes-Benz,” says Wolfgang Gehring, FOSS Ambassador with Mercedes-Benz Tech Innovation.  “Having everyone together on the GitHub platform is a great advantage for innersource.” 

Mercedes-Benz’s Developer Experience team operates a hybrid architecture on GitHub Enterprise, with around 115,000 repositories across ~4,300 organizations (August 2024, internal statistics), where the company can host its open source and innersource projects side-by-side. 

During the last few years, several promising innersource initiatives have emerged from this. For example, one library provides infrastructure components that can be reused across the company’s many divisions. Previously, each division may have had to build, secure, and maintain its own code, but now developers can work together to use and improve a centrally maintained innersource project. 

Now developers from across the company can work together and avoid reinventing the wheel. GitHub Copilot makes it even easier for developers from different teams to dive into each others’ code thanks to its ability to explain chunks of unfamiliar code as well as generate documents and comments to improve code readability. 

This boosts developer efficiency by preventing duplicative code and fosters internal contributions from outside the core developer team. Even marketers, sales, and HR teams can collaborate using GitHub Issues for project management and running daily meetings.


Doubling down on open source
In 2021, Mercedes-Benz published their FOSS Manifesto, emphasizing the value of open source and innersource for both the company and its developers. 

“GitHub is the enabler that opens the door to the open source world,” says Gehring. “We hope that this connection to the open source world will also help us to attract new talent.”

Internally, the company encourages employees to participate in FOSS activities and works to spread awareness of the benefits of both innersource and open source by hosting “FOSS Fridays.” Externally, Mercedes-Benz showcases its open source repositories to the community using e.g. GitHub Pages, which allows developers to quickly stand up full-fledged sites for their projects without leaving GitHub. 

“You can’t develop software anymore without using open source.”

“You can’t develop software anymore without using open source,” says Gehring, pointing to the company’s simultaneous use of and contributions to the Kubernetes open source project. “We want to be good citizens of the open source world, not just consume and take open source for granted. As a large enterprise, we have a responsibility to give back and drive open source forward.”

As part of Mercedes-Benz’s efforts to give back to open source communities, it also contributes to the GitHub Sponsors program, to help fund open source projects, developers, and maintainers. Gehring says that it’s important to do more than benefit from open source software. “Crucial parts of the open source infrastructure are maintained by a few hardworking individuals that often do it for free.” says Gehring. “Mercedes-Benz and many others use this code. Heartbleed and Log4Shell affected tools for example are used by a huge number of people and enterprises. It should be in the interest of all of us that we can rely on the foundational tools. That’s the reason why Mercedes-Benz supports the work of these people.”

CI/CD and infrastructure-as-code with GitHub Actions
Mercedes-Benz has adopted GitHub Actions to build, test, and deploy software, as well as to automate infrastructure using Terraform. Application manager Fabian Faulhaber says that GitHub Actions helps to streamline developer workflows and save time because it unifies everything into one system and it's well documented.  

Greater ease and efficiency
From automating onboarding to faster build processes across its ~115,000 repositories to enhancing the entire software development lifecycle with AI, Mercedes-Benz builds the software behind the world's most desirable cars with greater ease and efficiency. “It helps us onboard new software engineers and get them productive right away,” says Faulhaber. “We have all our source code, issues, and pull requests in one place. GitHub is a complete platform that frees us from menial tasks and enables us to do our best work.”

Interested in bringing GitHub Enterprise to your organization?

Start your free GitHub Enterprise trial.

Curious about other plans?from GitHub

Explore more from GitHub
The ReadME Project
Stories and voices from the developer community.

Learn more 
GitHub Copilot
AI coding agent for tasks, projects, and automated work.

Learn more 
Executive Insights
Get expert perspectives. Stay ahead with insights from industry leaders.

Learn more 
What will your story be?
Start collaborating with your team on GitHub

Free
The basics for individuals and organizations

$0 USD per month

Team
Advanced collaboration for individuals and organizations

$4 USD per month

Enterprise
Security, compliance, and flexible deployment

$21 USD per month

Want to use GitHub on your own?
Check out our plans for individuals 

Site-wide Links
The developer newsletter
Get tips, technical guides, and best practices. Twice a month. Right in your inbox.

Products
GitHub
Actions
Code Quality
Copilot
Codespaces
Code Security
Secret Protection
Pricing
Team
Resources
Roadmap
Compare GitHub
All Features
Developers
Developer API
Education
GitHub CLI
GitHub Desktop
GitHub Mobile
Integrations
MCP Registry
Training
Build with Copilot
Support
Docs
Community Forum
Professional Services
Premium Support
GitHub Status
Contact GitHub
Sitemap
Company
About
Why GitHub
Customer Stories
Blog
Careers
Inclusion
Partners
Social Impact
Shop
What is Git?
© 2026 GitHub, Inc.
Terms
Privacy
Manage cookies
Do not share my personal information
GitHub on LinkedIn
GitHub on Instagram
GitHub on YouTube
GitHub on X
GitHub on TikTok
GitHub on Twitch
GitHub’s organization on GitHub
adpBetty-dual-node/
├── .github/
│   └── workflows/
│       └── dual-node-ci.yml
├── config/
│   ├── nodes.yaml
│   └── nut/
│       ├── ups.conf
│       ├── upsd.conf
│       ├── upsd.users
│       ├── upsmon-node-a.conf
│       └── upsmon-node-b.conf
├── scripts/
│   ├── audit-gpg-signatures.sh
│   ├── dual-node-graceful-halt.sh
│   ├── safe-kvm-switch.sh
│   ├── setup-ufw-lockdown.sh
│   ├── backup-zstd-bundle.sh
│   └── ups_openmetrics_exporter.py
├── systemd/
│   ├── adpbetty-backup.service
│   ├── adpbetty-backup.timer
│   └── adpbetty-ups-exporter.service
├── tests/
│   └── test_dual_node_config.py
└── Makefile
Newegg.com
Conversation with Gemini
High-memory mini PCs for local LLMs

For local LLMs, unified memory capacity matters most because model weights and the KV cache must sit in fast memory to avoid slow disk swapping.

64GB Memory Mini PCs (Mid-to-Large Models & Long Context)
A 64GB memory pool gives you comfortable headroom for 20B–35B models and longer context windows without fighting tight memory limits.


7% off
GEEKOM A9 Mega mini pc AMD Ryzen AI Max+ 388 processor
$2,599.99
originally $2,799.99$2,799.99
Best Buy
& more
5.0 stars rating5.0

(5)

It pairs 64GB of quad-channel LPDDR5X-8000 memory with Radeon 8060S graphics and dual 10GbE ports for fast local model loading.



GMKtec EVO-X2 AI Mini PC AMD Ryzen AI Max+ 395
$2,199.99
originally $2,599.99$2,599.99
GMKtec
& more
5.0 stars rating5.0

(4)

This system uses a 16-core Ryzen AI Max+ 395 chip with 64GB of memory and Radeon 8060S graphics, though reviewers note cooling ramps up under sustained loads.



HP EliteDesk 8 Mini G1a Desktop Computer AMD Ryzen AI 7 350
$3,344.99
Newegg.com
& more
4.0 stars rating4.0

(6)

It combines 64GB of DDR5-5600 memory with an 8-core Ryzen AI 7 350 processor in a compact enterprise desktop footprint.


31% off
GMKtec EVO-T1 AI Mini PC Intel Core Ultra 9 285H RAM +
$829.99
originally $1,199.99$1,199.99
GMKtec
& more
3.6 stars rating3.6

(7)

Built around a Core Ultra 9 285H with 64GB of RAM and three M.2 slots, it offers strong storage expansion for local datasets.


50% off
Msi Cubi Nuc Ai+ Intel Core Ultra 7 355 Mini Desktop
$2,029.99
originally $4,059.98$4,059.98
Target
& more

This mini desktop includes 64GB of DDR5 memory and a 2TB NVMe SSD for local models and office workloads.

128GB Memory Mini PCs (70B+ & Heavy Mixture-of-Experts Models)
Stepping up to 128GB of unified memory lets you hold larger 70B or mixture-of-experts models and bigger KV caches in memory at once.


7% off
GMKtec EVO-X3 AI Mini PC AMD Ryzen AI Max+ 395
$3,799.99
originally $4,100$4,100
GMKtec
& more

It provides 128GB of LPDDR5X-8000 memory, Radeon 8060S graphics, and an OCuLink port for external GPU expansion.



AVGPC AI Mini PC Workstation AMD Ryzen AI Max+ 395
$4,990.00
Newegg.com
& more

This workstation pairs 128GB of LPDDR5X memory and Radeon 8060S graphics with 10GbE networking for local inference and data transfers.



Nimo Mini Pc Desktop, Amd Ryzen AI Max+ 395 128GB LPDDR5 8000MHz Ram 2TB Ssd Radeon 8060S 4K USB4.0 BT5.2 WiFi7 5.1GHz,for Coding and 3D Rendering,4L
$4,699.99
Nimo
& more
4.2 stars rating4.2

(66)

It packs 128GB of 8000MHz LPDDR5 memory and a 4TB SSD into a compact 2-liter case for large model storage.



HP ZGX G1n Workstation Mini PC NVIDIA GB10
$7,998.00
DirectDial

Built on the NVIDIA GB10 Grace Blackwell Superchip with 128GB of coherent unified memory and DGX OS, it targets CUDA and TensorRT workflows.



HP Z2 Mini G1a Workstation AMD Ryzen AI MAX PRO
$5,850.84
A5 IT
& more
4.4 stars rating4.4

(16)

This enterprise mini workstation brings 128GB of LPDDR5X memory and Ryzen AI Max+ Pro 395 compute, though some buyer reviews flag fan noise issues under load.


7% off
GEEKOM A9 Mega mini pc AMD Ryzen AI Max+ 388 processor
$2,599.99
originally $2,799.99$2,799.99
Best Buy
& more
5
(5)
Opens in a new window


GMKtec EVO-X2 AI Mini PC AMD Ryzen AI Max+ 395
$2,199.99
originally $2,599.99$2,599.99
GMKtec
& more
5
(4)
Opens in a new window


HP EliteDesk 8 Mini G1a Desktop Computer AMD Ryzen AI 7 350
$3,344.99
Newegg.com
& more
4
(6)
Opens in a new window


31% off
GMKtec EVO-T1 AI Mini PC Intel Core Ultra 9 285H RAM +
$829.99
originally $1,199.99$1,199.99
GMKtec
& more
3.6
(7)
Opens in a new window


50% off
Msi Cubi Nuc Ai+ Intel Core Ultra 7 355 Mini Desktop
$2,029.99
originally $4,059.98$4,059.98
Target
& more
Opens in a new window


7% off
GMKtec EVO-X3 AI Mini PC AMD Ryzen AI Max+ 395
$3,799.99
originally $4,100$4,100
GMKtec
& more
Opens in a new window


AVGPC AI Mini PC Workstation AMD Ryzen AI Max+ 395
$4,990.00
Newegg.com
& more
Opens in a new window


Nimo Mini Pc Desktop, Amd Ryzen AI Max+ 395 128GB LPDDR5 8000MHz Ram 2TB Ssd Radeon 8060S 4K USB4.0 BT5.2 WiFi7 5.1GHz,for Coding and 3D Rendering,4L
$4,699.99
Nimo
& more
4.2
(66)
Opens in a new window


HP ZGX G1n Workstation Mini PC NVIDIA GB10
$7,998.00
DirectDial
Opens in a new window


HP Z2 Mini G1a Workstation AMD Ryzen AI MAX PRO
$5,850.84
A5 IT
& more
4.4
(16)
Opens in a new window

Processor
Ryzen AI Max+ 388
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI 7 350
Processor
Core Ultra 9 285H
Processor
Core Ultra 7 355
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI Max+ 395
Processor
NVIDIA GB10 Superchip
Processor
Ryzen AI Max+ Pro 395
Memory
64GB LPDDR5X-8000
Memory
64GB
Memory
64GB DDR5-5600
Memory
64GB
Memory
64GB DDR5
Memory
128GB LPDDR5X-8000
Memory
128GB LPDDR5X
Memory
128GB LPDDR5-8000
Memory
128GB LPDDR5X
Memory
128GB LPDDR5X
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
Radeon 860M
Graphics
Intel Integrated
Graphics
Intel Integrated
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
NVIDIA Blackwell
Graphics
Radeon 8060S
Storage
2TB SSD
Storage
1TB SSD
Storage
1TB SSD
Storage
1TB SSD
Storage
2TB SSD
Storage
2TB SSD
Storage
1TB SSD
Storage
4TB SSD
Storage
4TB SSD
Storage
1TB SSD
Best for 64GB with strong iGPU bandwidth: Pick GEEKOM - A9 Mega mini pc AMD Ryzen AI Max+ 388 processor, Radeon 8060S Graphics, 64GB Quad-Channel RAM, 2TB SSD Storage - Silver for 64GB of 8000MT/s memory and Radeon 8060S graphics.

Best 128GB value with expansion: Pick GMKtec EVO-X3 AMD Ryzen AI Max+ 395 AI Mini PC - 128GB RAM + 2TB SSD / EU for 128GB of high-speed memory and an OCuLink port at a lower price than enterprise workstations.

Best for native CUDA workflows: Pick HP ZGX G1n Workstation - ARM Cortex X925 - 128 GB - 4 TB SSD - Mini PC - Black - TAA Compliant - NVIDIA GB10 Grace Blackwell Superchip Chip - DGX OS - if your stack depends on NVIDIA Blackwell and CUDA.

Linux ROCm and llama.cpp support on AMD mini PCs

On AMD Ryzen AI Max mini PCs (such as the Ryzen AI Max+ 395 and Max+ 388 with Radeon 8060S graphics, target gfx1151), both ROCm and Vulkan work on Linux with llama.cpp, though each backend has clear trade-offs.   
Mini AI PCs

ROCm vs. Vulkan on Linux (gfx1151)
Official ROCm Support: AMD's ROCm releases list the Ryzen AI Max+ 395 (gfx1151) and include kernels for it in llama.cpp ROCm builds. You need a supported Linux setup (such as Ubuntu 26.04 or Ubuntu 24.04.4 with a newer kernel like 6.17 HWE or 6.16.9+), user membership in the render and video groups, and ROCm runtime libraries installed.   
Axiomi
+ 1

When ROCm Shines: Benchmarks and guides note ROCm/HIP can help on long-context dense models or PyTorch/ComfyUI workloads where prefill or compute-heavy paths benefit from ROCm libraries. Some users report version-sensitive speed differences across ROCm releases, so testing your exact model and build matters.   
Mini AI PCs

Why Many Pick Vulkan (RADV): llama.cpp also ships Vulkan builds that run over standard Mesa drivers without installing ROCm. Community benchmarks often favor Vulkan for single-user GGUF text generation, MoE models, and easier day-to-day stability across kernel updates.   
Axiomi
+ 1

Key Linux Setup Details for Shared Memory
GTT & TTM Limits: Because integrated GPUs share system RAM, Linux kernel parameters (amdgpu.gttsize and ttm.pages_limit) and BIOS/UMA settings control how much unified memory the GPU can allocate for large models and KV caches.

Loading & Benchmarking: Current llama.cpp guides recommend testing both the ROCm and Vulkan binaries with llama-bench on your target model, and checking flags like --load-mode none if you hit memory-mapping quirks on large models.


OpenClaw DC
+ 1
Mini PCs Suited for Linux & llama.cpp Workloads


MINISFORUM MS-S1 Max Mini Workstation AMD Ryzen AI Max+ 395 Radeon 8060S Graphics
$3,899.00
Newegg.com
& more

Its 128GB of LPDDR5x memory and dual 10GbE ports fit large local models and fast networked model transfers on a Linux workstation.



Minisforum MS-S1 Max Next-Gen AI Workstation
$2,999.99
Micro Center
& more
4.3 stars rating4.3

(3)

This 64GB Ryzen AI Max+ 395 version pairs high-speed 8000MT/s memory with Radeon 8060S graphics, and a buyer review notes switching to Ubuntu Server for local AI models.


22% off
MINISFORUM T5 Max-388 Mini PC AMWrite a Bash script to install and harden a self-hosted GitHub Actions runner on my secondary Ubuntu/Debian node with UFW rules.Write a script to verify SHA-256 manifests and copy the latest Zstandard bare-mirror archives onto my mounted exFAT USB drive safely.Skip to content
Navigation Menu

Customer Stories


GitHub Enterprise
Automotive excellence at Mercedes-Benz and seamless developer experience on GitHub go hand in hand.
90%
Source code on GitHub
2M
lines of code accepted with GitHub Copilot
30M+
weekly time savings per dev with Copilot

  Play video
Location
Stuttgart, Germany
Industry
Automotive
Number of Seats
55,000+
Problem
Mercedes-Benz' scattered technology stack created siloes and slowed collaboration across the company.

Solution
Adopted GitHub’s platform to unify source code, promote collaboration and efficiency with open source and innersource, and drive even more innovation with GitHub’s AI-powered software development platform.

The Mercedes-Benz EQS is like a data center on wheels. Its MBUX (Mercedes-Benz User Experience) Hyperscreen, for example, merges multiple displays seamlessly into an impressive, 141-centimeter wide curved screen offering infotainment, facial recognition, and more. Behind the scenes, eight CPU cores and 24 GBs of RAM running at 46.4 GB per second monitor up to 350 sensors, provide speech processing for “Hey Mercedes” in 27 languages, and use AI to make sure driver and copilot alike never need to search for the most relevant infotainment, comfort, or vehicle functions. 

With millions of lines of code powering this experience, Mercedes-Benz is more than a high-end automotive manufacturer, it’s a state-of-the-art technology company—and GitHub has been part of the company’s digital transformation in recent years.

Like many companies going through a digital transformation, Mercedes-Benz did not have a unified solution for managing code in the beginning. Instead, their IT department managed their source code with multiple tools. They soon realized that they needed a unified platform to accelerate software delivery and promote collaboration through leveraging innersource and open source. So Mercedes-Benz chose GitHub for enterprise IT, because many of its developers are already familiar with GitHub. 

“We are digitally transforming as a company,” explains Mercedes-Benz Senior Principal Software Engineer Andy Krieger. “We want to be a software-driven car manufacturer, and GitHub supports us on our way forward.”


1,000,000 lines of AI-powered code in the first year with GitHub Copilot
Mercedes-Benz unified their DevOps platform on GitHub, and in July 2023 adopted GitHub Copilot to accelerate productivity and innovation, boost collaboration, and improve developer experience. Today, more than 5,000 developers at Mercedes-Benz use Copilot and Copilot Chat to write code faster, with fewer errors, and employ a more diverse set of possible solutions. To date, they have accepted more than two million lines of code.

“GitHub Copilot emerged as the preferred choice. Through its ability to automate coding tasks, provide astute code suggestions, seamlessly integrate into workflows, grasp development context, offer versatility, promote collaboration and leverage cutting-edge technology, it greatly speeds up the development” says Krieger.

When choosing to adopt AI, Mercedes-Benz made a strategic decision to embrace the technology early, recognizing its transformative potential within the automotive industry.

“Advanced AI-driven software development tools have the potential to reshape the automotive industry, offering the promise of faster development cycles, enhanced code quality, and greater innovation,“ says Dionysios Satikidis, head of developer experience at Mercedes-Benz.

With the time savings Copilot unlocks, our developers are empowered to spend more time on the tasks they enjoy the most — creative-problem solving, innovative projects and experimentation.

Mercedes’ developers report they’re able to code faster with fewer errors, saving at least a half hour every week with Copilot, as they are less susceptible to disruptions and able to stay in their flow state longer. Copilot acts as an AI pair programmer and collaborator that is always available to answer questions, explain code, make suggestions, and act as a sounding board—in addition to writing code.

“With the time savings Copilot unlocks, our developers are empowered to spend more time on the tasks they enjoy most — creative-problem solving, innovative projects and experimentation,” says Jasmine Ramos, an IT principal product manager at Mercedes-Benz. “More time for creativity, less boilerplate.”

Uniting 55,000+ developers on GitHub’s unified DevOps platform for collaboration and innersource
Mercedes-Benz now hosts a majority of the enterprise IT source code its developers have created over the last decade on GitHub, where more than 55.000 developers can collaborate across divisions. “GitHub helps collaboration between different business units within Mercedes-Benz,” says Wolfgang Gehring, FOSS Ambassador with Mercedes-Benz Tech Innovation.  “Having everyone together on the GitHub platform is a great advantage for innersource.” 

Mercedes-Benz’s Developer Experience team operates a hybrid architecture on GitHub Enterprise, with around 115,000 repositories across ~4,300 organizations (August 2024, internal statistics), where the company can host its open source and innersource projects side-by-side. 

During the last few years, several promising innersource initiatives have emerged from this. For example, one library provides infrastructure components that can be reused across the company’s many divisions. Previously, each division may have had to build, secure, and maintain its own code, but now developers can work together to use and improve a centrally maintained innersource project. 

Now developers from across the company can work together and avoid reinventing the wheel. GitHub Copilot makes it even easier for developers from different teams to dive into each others’ code thanks to its ability to explain chunks of unfamiliar code as well as generate documents and comments to improve code readability. 

This boosts developer efficiency by preventing duplicative code and fosters internal contributions from outside the core developer team. Even marketers, sales, and HR teams can collaborate using GitHub Issues for project management and running daily meetings.


Doubling down on open source
In 2021, Mercedes-Benz published their FOSS Manifesto, emphasizing the value of open source and innersource for both the company and its developers. 

“GitHub is the enabler that opens the door to the open source world,” says Gehring. “We hope that this connection to the open source world will also help us to attract new talent.”

Internally, the company encourages employees to participate in FOSS activities and works to spread awareness of the benefits of both innersource and open source by hosting “FOSS Fridays.” Externally, Mercedes-Benz showcases its open source repositories to the community using e.g. GitHub Pages, which allows developers to quickly stand up full-fledged sites for their projects without leaving GitHub. 

“You can’t develop software anymore without using open source.”

“You can’t develop software anymore without using open source,” says Gehring, pointing to the company’s simultaneous use of and contributions to the Kubernetes open source project. “We want to be good citizens of the open source world, not just consume and take open source for granted. As a large enterprise, we have a responsibility to give back and drive open source forward.”

As part of Mercedes-Benz’s efforts to give back to open source communities, it also contributes to the GitHub Sponsors program, to help fund open source projects, developers, and maintainers. Gehring says that it’s important to do more than benefit from open source software. “Crucial parts of the open source infrastructure are maintained by a few hardworking individuals that often do it for free.” says Gehring. “Mercedes-Benz and many others use this code. Heartbleed and Log4Shell affected tools for example are used by a huge number of people and enterprises. It should be in the interest of all of us that we can rely on the foundational tools. That’s the reason why Mercedes-Benz supports the work of these people.”

CI/CD and infrastructure-as-code with GitHub Actions
Mercedes-Benz has adopted GitHub Actions to build, test, and deploy software, as well as to automate infrastructure using Terraform. Application manager Fabian Faulhaber says that GitHub Actions helps to streamline developer workflows and save time because it unifies everything into one system and it's well documented.  

Greater ease and efficiency
From automating onboarding to faster build processes across its ~115,000 repositories to enhancing the entire software development lifecycle with AI, Mercedes-Benz builds the software behind the world's most desirable cars with greater ease and efficiency. “It helps us onboard new software engineers and get them productive right away,” says Faulhaber. “We have all our source code, issues, and pull requests in one place. GitHub is a complete platform that frees us from menial tasks and enables us to do our best work.”

Interested in bringing GitHub Enterprise to your organization?

Start your free GitHub Enterprise trial.

Curious about other plans?from GitHub

Explore more from GitHub
The ReadME Project
Stories and voices from the developer community.

Learn more 
GitHub Copilot
AI coding agent for tasks, projects, and automated work.

Learn more 
Executive Insights
Get expert perspectives. Stay ahead with insights from industry leaders.

Learn more 
What will your story be?
Start collaborating with your team on GitHub

Free
The basics for individuals and organizations

$0 USD per month

Team
Advanced collaboration for individuals and organizations

$4 USD per month

Enterprise
Security, compliance, and flexible deployment

$21 USD per month

Want to use GitHub on your own?
Check out our plans for individuals 

Site-wide Links
The developer newsletter
Get tips, technical guides, and best practices. Twice a month. Right in your inbox.

Products
GitHub
Actions
Code Quality
Copilot
Codespaces
Code Security
Secret Protection
Pricing
Team
Resources
Roadmap
Compare GitHub
All Features
Developers
Developer API
Education
GitHub CLI
GitHub Desktop
GitHub Mobile
Integrations
MCP Registry
Training
Build with Copilot
Support
Docs
Community Forum
Professional Services
Premium Support
GitHub Status
Contact GitHub
Sitemap
Company
About
Why GitHub
Customer Stories
Blog
Careers
Inclusion
Partners
Social Impact
Shop
What is Git?
© 2026 GitHub, Inc.
Terms
Privacy
Manage cookies
Do not share my personal information
GitHub on LinkedIn
GitHub on Instagram
GitHub on YouTube
GitHub on X
GitHub on TikTok
GitHub on Twitch
GitHub’s organization on GitHub
adpBetty-dual-node/
├── .github/
│   └── workflows/
│       └── dual-node-ci.yml
├── config/
│   ├── nodes.yaml
│   └── nut/
│       ├── ups.conf
│       ├── upsd.conf
│       ├── upsd.users
│       ├── upsmon-node-a.conf
│       └── upsmon-node-b.conf
├── scripts/
│   ├── audit-gpg-signatures.sh
│   ├── dual-node-graceful-halt.sh
│   ├── safe-kvm-switch.sh
│   ├── setup-ufw-lockdown.sh
│   ├── backup-zstd-bundle.sh
│   └── ups_openmetrics_exporter.py
├── systemd/
│   ├── adpbetty-backup.service
│   ├── adpbetty-backup.timer
│   └── adpbetty-ups-exporter.service
├── tests/
│   └── test_dual_node_config.py
└── Makefile
32
Conversation with Gemini
High-memory mini PCs for local LLMs

For local LLMs, unified memory capacity matters most because model weights and the KV cache must sit in fast memory to avoid slow disk swapping.

64GB Memory Mini PCs (Mid-to-Large Models & Long Context)
A 64GB memory pool gives you comfortable headroom for 20B–35B models and longer context windows without fighting tight memory limits.


7% off
GEEKOM A9 Mega mini pc AMD Ryzen AI Max+ 388 processor
$2,599.99
originally $2,799.99$2,799.99
Best Buy
& more
5.0 stars rating5.0

(5)

It pairs 64GB of quad-channel LPDDR5X-8000 memory with Radeon 8060S graphics and dual 10GbE ports for fast local model loading.



GMKtec EVO-X2 AI Mini PC AMD Ryzen AI Max+ 395
$2,199.99
originally $2,599.99$2,599.99
GMKtec
& more
5.0 stars rating5.0

(4)

This system uses a 16-core Ryzen AI Max+ 395 chip with 64GB of memory and Radeon 8060S graphics, though reviewers note cooling ramps up under sustained loads.



HP EliteDesk 8 Mini G1a Desktop Computer AMD Ryzen AI 7 350
$3,344.99
Newegg.com
& more
4.0 stars rating4.0

(6)

It combines 64GB of DDR5-5600 memory with an 8-core Ryzen AI 7 350 processor in a compact enterprise desktop footprint.


31% off
GMKtec EVO-T1 AI Mini PC Intel Core Ultra 9 285H RAM +
$829.99
originally $1,199.99$1,199.99
GMKtec
& more
3.6 stars rating3.6

(7)

Built around a Core Ultra 9 285H with 64GB of RAM and three M.2 slots, it offers strong storage expansion for local datasets.


50% off
Msi Cubi Nuc Ai+ Intel Core Ultra 7 355 Mini Desktop
$2,029.99
originally $4,059.98$4,059.98
Target
& more

This mini desktop includes 64GB of DDR5 memory and a 2TB NVMe SSD for local models and office workloads.

128GB Memory Mini PCs (70B+ & Heavy Mixture-of-Experts Models)
Stepping up to 128GB of unified memory lets you hold larger 70B or mixture-of-experts models and bigger KV caches in memory at once.


7% off
GMKtec EVO-X3 AI Mini PC AMD Ryzen AI Max+ 395
$3,799.99
originally $4,100$4,100
GMKtec
& more

It provides 128GB of LPDDR5X-8000 memory, Radeon 8060S graphics, and an OCuLink port for external GPU expansion.



AVGPC AI Mini PC Workstation AMD Ryzen AI Max+ 395
$4,990.00
Newegg.com
& more

This workstation pairs 128GB of LPDDR5X memory and Radeon 8060S graphics with 10GbE networking for local inference and data transfers.



Nimo Mini Pc Desktop, Amd Ryzen AI Max+ 395 128GB LPDDR5 8000MHz Ram 2TB Ssd Radeon 8060S 4K USB4.0 BT5.2 WiFi7 5.1GHz,for Coding and 3D Rendering,4L
$4,699.99
Nimo
& more
4.2 stars rating4.2

(66)

It packs 128GB of 8000MHz LPDDR5 memory and a 4TB SSD into a compact 2-liter case for large model storage.



HP ZGX G1n Workstation Mini PC NVIDIA GB10
$7,998.00
DirectDial

Built on the NVIDIA GB10 Grace Blackwell Superchip with 128GB of coherent unified memory and DGX OS, it targets CUDA and TensorRT workflows.



HP Z2 Mini G1a Workstation AMD Ryzen AI MAX PRO
$5,850.84
A5 IT
& more
4.4 stars rating4.4

(16)

This enterprise mini workstation brings 128GB of LPDDR5X memory and Ryzen AI Max+ Pro 395 compute, though some buyer reviews flag fan noise issues under load.


7% off
GEEKOM A9 Mega mini pc AMD Ryzen AI Max+ 388 processor
$2,599.99
originally $2,799.99$2,799.99
Best Buy
& more
5
(5)
Opens in a new window


GMKtec EVO-X2 AI Mini PC AMD Ryzen AI Max+ 395
$2,199.99
originally $2,599.99$2,599.99
GMKtec
& more
5
(4)
Opens in a new window


HP EliteDesk 8 Mini G1a Desktop Computer AMD Ryzen AI 7 350
$3,344.99
Newegg.com
& more
4
(6)
Opens in a new window


31% off
GMKtec EVO-T1 AI Mini PC Intel Core Ultra 9 285H RAM +
$829.99
originally $1,199.99$1,199.99
GMKtec
& more
3.6
(7)
Opens in a new window


50% off
Msi Cubi Nuc Ai+ Intel Core Ultra 7 355 Mini Desktop
$2,029.99
originally $4,059.98$4,059.98
Target
& more
Opens in a new window


7% off
GMKtec EVO-X3 AI Mini PC AMD Ryzen AI Max+ 395
$3,799.99
originally $4,100$4,100
GMKtec
& more
Opens in a new window


AVGPC AI Mini PC Workstation AMD Ryzen AI Max+ 395
$4,990.00
Newegg.com
& more
Opens in a new window


Nimo Mini Pc Desktop, Amd Ryzen AI Max+ 395 128GB LPDDR5 8000MHz Ram 2TB Ssd Radeon 8060S 4K USB4.0 BT5.2 WiFi7 5.1GHz,for Coding and 3D Rendering,4L
$4,699.99
Nimo
& more
4.2
(66)
Opens in a new window


HP ZGX G1n Workstation Mini PC NVIDIA GB10
$7,998.00
DirectDial
Opens in a new window


HP Z2 Mini G1a Workstation AMD Ryzen AI MAX PRO
$5,850.84
A5 IT
& more
4.4
(16)
Opens in a new window

Processor
Ryzen AI Max+ 388
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI 7 350
Processor
Core Ultra 9 285H
Processor
Core Ultra 7 355
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI Max+ 395
Processor
NVIDIA GB10 Superchip
Processor
Ryzen AI Max+ Pro 395
Memory
64GB LPDDR5X-8000
Memory
64GB
Memory
64GB DDR5-5600
Memory
64GB
Memory
64GB DDR5
Memory
128GB LPDDR5X-8000
Memory
128GB LPDDR5X
Memory
128GB LPDDR5-8000
Memory
128GB LPDDR5X
Memory
128GB LPDDR5X
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
Radeon 860M
Graphics
Intel Integrated
Graphics
Intel Integrated
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
NVIDIA Blackwell
Graphics
Radeon 8060S
Storage
2TB SSD
Storage
1TB SSD
Storage
1TB SSD
Storage
1TB SSD
Storage
2TB SSD
Storage
2TB SSD
Storage
1TB SSD
Storage
4TB SSD
Storage
4TB SSD
Storage
1TB SSD
Best for 64GB with strong iGPU bandwidth: Pick GEEKOM - A9 Mega mini pc AMD Ryzen AI Max+ 388 processor, Radeon 8060S Graphics, 64GB Quad-Channel RAM, 2TB SSD Storage - Silver for 64GB of 8000MT/s memory and Radeon 8060S graphics.

Best 128GB value with expansion: Pick GMKtec EVO-X3 AMD Ryzen AI Max+ 395 AI Mini PC - 128GB RAM + 2TB SSD / EU for 128GB of high-speed memory and an OCuLink port at a lower price than enterprise workstations.

Best for native CUDA workflows: Pick HP ZGX G1n Workstation - ARM Cortex X925 - 128 GB - 4 TB SSD - Mini PC - Black - TAA Compliant - NVIDIA GB10 Grace Blackwell Superchip Chip - DGX OS - if your stack depends on NVIDIA Blackwell and CUDA.

Linux ROCm and llama.cpp support on AMD mini PCs

On AMD Ryzen AI Max mini PCs (such as the Ryzen AI Max+ 395 and Max+ 388 with Radeon 8060S graphics, target gfx1151), both ROCm and Vulkan work on Linux with llama.cpp, though each backend has clear trade-offs.   
Mini AI PCs

ROCm vs. Vulkan on Linux (gfx1151)
Official ROCm Support: AMD's ROCm releases list the Ryzen AI Max+ 395 (gfx1151) and include kernels for it in llama.cpp ROCm builds. You need a supported Linux setup (such as Ubuntu 26.04 or Ubuntu 24.04.4 with a newer kernel like 6.17 HWE or 6.16.9+), user membership in the render and video groups, and ROCm runtime libraries installed.   
Axiomi
+ 1

When ROCm Shines: Benchmarks and guides note ROCm/HIP can help on long-context dense models or PyTorch/ComfyUI workloads where prefill or compute-heavy paths benefit from ROCm libraries. Some users report version-sensitive speed differences across ROCm releases, so testing your exact model and build matters.   
Mini AI PCs

Why Many Pick Vulkan (RADV): llama.cpp also ships Vulkan builds that run over standard Mesa drivers without installing ROCm. Community benchmarks often favor Vulkan for single-user GGUF text generation, MoE models, and easier day-to-day stability across kernel updates.   
Axiomi
+ 1

Key Linux Setup Details for Shared Memory
GTT & TTM Limits: Because integrated GPUs share system RAM, Linux kernel parameters (amdgpu.gttsize and ttm.pages_limit) and BIOS/UMA settings control how much unified memory the GPU can allocate for large models and KV caches.

Loading & Benchmarking: Current llama.cpp guides recommend testing both the ROCm and Vulkan binaries with llama-bench on your target model, and checking flags like --load-mode none if you hit memory-mapping quirks on large models.


OpenClaw DC
+ 1
Mini PCs Suited for Linux & llama.cpp Workloads


MINISFORUM MS-S1 Max Mini Workstation AMD Ryzen AI Max+ 395 Radeon 8060S Graphics
$3,899.00
Newegg.com
& more

Its 128GB of LPDDR5x memory and dual 10GbE ports fit large local models and fast networked model transfers on a Linux workstation.



Minisforum MS-S1 Max Next-Gen AI Workstation
$2,999.99
Micro Center
& more
4.3 stars rating4.3

(3)

This 64GB Ryzen AI Max+ 395 version pairs high-speed 8000MT/s memory with Radeon 8060S graphics, and a buyer review notes switching to Ubuntu Server for local AI models.


22% off
MINISFORUM T5 Max-388 Mini PC AMD Ryzen AI Max+ 388
$1,529.00
originally $1,949$1,949
Minisforum
& more

Built around the Ryzen AI Max+ 388 and Radeon 8060S graphics, it gives you a lower-cost entry point into the Radeon 8060S family for smaller local models.



GMKtec EVO-X2 AI Mini PC AMD Ryzen AI Max+ 395
$7,339.00
openelabus
& more
5.0 stars rating5.0

(4)

It packs 128GB of RAM and Radeon 8060S graphics for big local models, though reviewers note fans work hard under sustained loads and ROCm tooling is less mature than CUDA.



Nimo Mini Pc Desktop, Amd Ryzen Ai Max+ 395 128GB LPDDR5 8000MHz Ram 2TB Ssd Radeon 8060S 4K USB4.0 BT5.2 WiFi7 5.1GHz,for Coding and 3D Rendering,2L
$3,899.99
originally $4,699.99$4,699.99
Nimo
& more
4.2 stars rating4.2

(70)

With 128GB of 8000MHz LPDDR5 memory and two M.2 slots, it offers roomy capacity for storing and loading quantized GGUF models.


21% off
CWWK CW-A9 Ryzen AI Max+ 395 AI Mini PC AMD Ryzen AI Max+ 395 / 128GB RAM + 4TB SSD
$3,729.00
Was $4,729
CWWK

This 128GB model pairs a 4TB SSD with Ryzen AI Max+ 395 and Radeon 8060S graphics so you can keep multiple large models on disk.


MINISFORUM MS-S1 Max Mini Workstation AMD Ryzen AI Max+ 395 Radeon 8060S Graphics
$3,899.00
Newegg.com
& more
Opens in a new window


Minisforum MS-S1 Max Next-Gen AI Workstation
$2,999.99
Micro Center
& more
4.3
(3)
Opens in a new window


22% off
MINISFORUM T5 Max-388 Mini PC AMD Ryzen AI Max+ 388
$1,529.00
originally $1,949$1,949
Minisforum
& more
Opens in a new window


GMKtec EVO-X2 AI Mini PC AMD Ryzen AI Max+ 395
$7,339.00
openelabus
& more
5
(4)
Opens in a new window


Nimo Mini Pc Desktop, Amd Ryzen Ai Max+ 395 128GB LPDDR5 8000MHz Ram 2TB Ssd Radeon 8060S 4K USB4.0 BT5.2 WiFi7 5.1GHz,for Coding and 3D Rendering,2L
$3,899.99
originally $4,699.99$4,699.99
Nimo
& more
4.2
(70)
Opens in a new window


21% off
CWWK CW-A9 Ryzen AI Max+ 395 AI Mini PC AMD Ryzen AI Max+ 395 / 128GB RAM + 4TB SSD
$3,729.00
Was $4,729
CWWK
Opens in a new window

Processor
Ryzen AI Max+ 395
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI Max+ 388
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI Max+ 395
Processor
Ryzen AI Max+ 395
Memory
128GB LPDDR5x
Memory
64GB LPDDR5x-8000
Memory
LPDDR5-6400
Memory
128GB RAM
Memory
128GB LPDDR5-8000
Memory
128GB LPDDR5X
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Graphics
Radeon 8060S
Storage
2TB SSD
Storage
Not listed
Storage
Not listed
Storage
2TB SSD
Storage
2TB SSD
Storage
4TB SSD
For large 70B+ GGUF models on Linux: Choose a 128GB Ryzen AI Max+ 395 system like MINISFORUM MS-S1 Max Mini Workstation, AMD Ryzen AI Max+ 395 (16C/32T), Radeon 8060S Graphics, 128GB LPDDR5x RAM 2TB SSD, 2x10G RJ45 Port, WiFi7, HDMI and test both Vulkan and ROCm on your exact prompts.

For lower cost with 64GB: Choose Minisforum MS-S1 MAX Next-Gen AI Workstation; AMD Ryzen AI Max+ 395 3.0GHz Processor; 64GB LPDDR5x-8000 RAM or MINISFORUM T5 Max-388 Mini PC | AMD Ryzen AI Max+ 388 | LPDDR5-6400 MT/s if your target models fit comfortably in 64GB or less.

Super alien computers

There isn't a major computer brand named Super Alien, so this usually points to either Alienware gaming desktops or compact AI supercomputers built for heavy local workloads.

Alienware Gaming & AI Desktops
Alienware builds gaming towers with NVIDIA RTX graphics, liquid cooling, and AlienFX lighting. They give you dedicated GPU VRAM and strong single-thread speeds for gaming and GPU-accelerated tasks.   
GamesRadar



Alienware Area-51 Gaming Desktop Windows 11
$5,499.99
Dell
& more
4.2 stars rating4.2

(75)

It pairs a 16-core Ryzen 9 9950X3D with an RTX 5080 (16GB) and a 1500W power supply, though 32GB of RAM is modest for large local LLMs compared to 128GB mini PCs.



Alienware Area-51 Gaming Desktop Intel Core Ultra 9 285K
$6,199.99
Best Buy
& more
4.8 stars rating4.8

(5)

This flagship tower uses a Core Ultra 9 285K, RTX 5080 (16GB), and 360mm liquid cooling with positive-pressure airflow for heavy sustained loads.



Alienware Aurora Gaming Desktop Intel Core Ultra 9 Series 2 285 2025
$3,649.99
Best Buy
5.0 stars rating5.0

(3)

It combines a Core Ultra 9 285 and RTX 5070 (12GB) with a 2TB SSD, while reviewers highlight quiet operation and smooth startup.



Alienware Aurora Core Ultra 9 285 RTX 5070 Ti
$4,199.00
B&H Photo-Video-Audio
& more
5.0 stars rating5.0

(1)

This configuration pairs a Core Ultra 9 285 with an RTX 5070 Ti and 32GB of DDR5 RAM in a compact tower with Wi-Fi 7 and 2.5GbE Ethernet.



Alienware Aurora R14 Liquid Cooled Gaming Desktop AMD Ryzen 9 5900 32gb 3466MHz RAM
$2,199.99
Ready-Set-Game.com
5.0 stars rating5.0

(1)

An older Ryzen 9 5900 and 32GB DDR4 liquid-cooled tower that suits budget builds rather than modern AI workloads.

Compact AI Supercomputers
If you want a small desktop built specifically for local AI inference and tuning, compact NVIDIA Grace Blackwell systems pack huge unified memory pools into a small box.



GIGABYTE AI TOP ATOM Personal AI Supercomputer Arm Cortex-X295 + Cortex A725
$6,999.99
Newegg.com

It provides 128GB of LPDDR5X memory and NVIDIA Blackwell architecture on an Arm CPU for local AI prototyping and inference.



ASUS Ascent GX10
$8,499.99
uShopMall.com - Since 2007
& more
4.4 stars rating4.4

(125)

This compact system pairs an NVIDIA GB10 superchip with 128GB of unified memory, 10GbE, and 200GbE ports for clustering two units on 405B-scale models, and buyers praise its quiet cooling.



Asus ExpertCenter Pro ET900N G3 AI Workstation
$123,375.00
CyberPowerPC
5.0 stars rating5.0

(1)

An ultra-high-end workstation with 748GB of coherent memory and DGX OS for massive local models, priced far above typical desktop or mini PC budgets.


Alienware Area-51 Gaming Desktop Windows 11
$5,499.99
Dell
& more
4.2
(75)
Opens in a new window


Alienware Area-51 Gaming Desktop Intel Core Ultra 9 285K
$6,199.99
Best Buy
& more
4.8
(5)
Opens in a new window


Alienware Aurora Gaming Desktop Intel Core Ultra 9 Series 2 285 2025
$3,649.99
Best Buy
5
(3)
Opens in a new window


Alienware Aurora Core Ultra 9 285 RTX 5070 Ti
$4,199.00
B&H Photo-Video-Audio
& more
5
(1)
Opens in a new window


Alienware Aurora R14 Liquid Cooled Gaming Desktop AMD Ryzen 9 5900 32gb 3466MHz RAM
$2,199.99
Ready-Set-Game.com
5
(1)
Opens in a new window


GIGABYTE AI TOP ATOM Personal AI Supercomputer Arm Cortex-X295 + Cortex A725
$6,999.99
Newegg.com
Opens in a new window


ASUS Ascent GX10
$8,499.99
uShopMall.com - Since 2007
& more
4.4
(125)
Opens in a new window


Asus ExpertCenter Pro ET900N G3 AI Workstation
$123,375.00
CyberPowerPC
5
(1)
Opens in a new window

Processor
Ryzen 9 9950X3D
Processor
Core Ultra 9 285K
Processor
Core Ultra 9 285
Processor
Core Ultra 9 285
Processor
Ryzen 9 5900
Processor
Arm Cortex-X295 + A725
Processor
NVIDIA GB10 Superchip
Processor
NVIDIA Grace 72-Core
Memory
32GB DDR5
Memory
32GB Memory
Memory
32GB Memory
Memory
32GB DDR5
Memory
32GB DDR4
Memory
128GB LPDDR5X
Memory
128GB LPDDR5X
Memory
748GB Coherent
Graphics
RTX 5080 (16GB)
Graphics
RTX 5080 (16GB)
Graphics
RTX 5070 (12GB)
Graphics
RTX 5070 Ti
Graphics
Not listed
Graphics
NVIDIA Blackwell
Graphics
NVIDIA GB10 Blackwell
Graphics
Blackwell Ultra GPU
Storage
1TB SSD
Storage
2TB SSD
Storage
2TB SSD
Storage
1TB SSD
Storage
1TB SSD
Storage
2TB SSD
Storage
1TB SSD
Storage
4TB SSD
For gaming and dedicated RTX graphics: Choose Alienware - Area-51 Gaming Desktop - Intel Core Ultra 9 Series 2 2024 - 32GB Memory - NVIDIA GeForce RTX 5080 16GB - 2TB Storage - Lunar Silver for strong cooling and 16GB of GDDR7 VRAM.

For 128GB unified memory in a small AI box: Choose ASUS Ascent GX10 AI Supercomputer | GB10 | uShopMall 1TB NVMe SSD or GIGABYTE AI TOP ATOM Personal AI Supercomputer, Arm Cortex-X295 + Cortex A725, NVIDIA Blackwell Architecture, 128GB LPDDR5X, 2TB PCIe 4.0 NVMe SSD, NV for CUDA and large-model memory headroom.

Gaming towers with 64GB RAM for heavy workloads

64GB of RAM in a gaming tower gives you roomy headroom for heavy multitasking, big datasets, and local workloads alongside gaming. Note that dedicated GPU VRAM still sets the ceiling for pure GPU-resident models.   
CLX Gaming

High-Performance Gaming Towers with 64GB RAM
These towers pair 64GB of DDR5 memory with strong CPUs and NVIDIA RTX GPUs for heavy daily workloads and gaming.   
Best Mamba


13% off
Lenovo Legion Tower 7i Desktop Computer
$4,599.00
originally $5,299$5,299
B&H Photo-Video-Audio
4.7 stars rating4.7

(11)

It combines a 24-core Core Ultra 9 285K processor, 64GB DDR5-5600 RAM, and an RTX 5080 (16GB) in a tower built for heavy engineering and multitasking.


43% off
OMEN 35L Gaming Desktop GT16-0285t PC Intel Core Ultra 9
$3,699.99
originally $6,499.99$6,499.99
HyperX
4.0 stars rating4.0

(101)

This tower pairs a Core Ultra 9 CPU and RTX 5080 with 64GB of RAM and a 2TB SSD, using standard-style OMEN components for straightforward upgrades.


14% off
CLX Horus Gaming Desktop Computer AMD Ryzen 7 9800X3D
$4,799.99
originally $5,599.99$5,599.99
Target
& more
5.0 stars rating5.0

(1)

It pairs a liquid-cooled Ryzen 7 9800X3D and RTX 5070 Ti (16GB) with 64GB DDR5 and 8TB of combined SSD and hard drive storage.


10% off
CLX SET PC
$4,499.99
originally $4,999.99$4,999.99
Adorama
& more
4.2 stars rating4.2

(10)

This liquid-cooled build runs a 24-core Core i9-14900KF, 64GB DDR5, and an RTX 5070 (12GB) with a 360mm cooler and large bulk storage.


12% off
CLX SET Gaming Desktop Intel i9 64GB RTX 4070
$4,169.99
originally $4,719.99$4,719.99
Adorama
5.0 stars rating5.0

(3)

It offers a 24-core Core i9-13900KF, 64GB DDR5-5600, and an RTX 4070 (12GB) inside a dual-chamber glass case with generous storage capacity.

Workstation-Style Towers with 64GB RAM
Workstation towers focus on sustained multi-core compute, reliability, and pro-tier GPUs when heavy workloads outweigh high-refresh gaming.   
Corsair



AVADirect Black Workstation PC, FLUX, INTEL Core Ultra 9 285, 64GB DDR5 RAM, 1TB M.2 NVMe, NVIDIA GeForce RTX 5080 16GB, WiFi
$5,839.40
AVADirect Custom Computers

It pairs a 24-core Core Ultra 9 285 and RTX 5080 (16GB) with 64GB DDR5 and a 1000W power supply in an airflow-focused case.



HP Z2 TWR G1I U7265 64GB/1TB PC INTEL CORE ULTRA7 265, 1TB SSD, 64GB DDR5, NVD R
$7,208.50
JTF Corp
4.5 stars rating4.5

(54)

This compact tower workstation runs a Core Ultra 7 265 and 64GB DDR5 with workstation validation, though its entry RTX A400 graphics suit lighter GPU tasks than gaming cards.



HP Z4 G5 Workstation Intel Xeon @ ECC DDR5
$14,475.43
Monitors.com

Built around a 16-core Xeon W5-2465X, 64GB ECC DDR5, and an RTX Pro 5000 Blackwell (72GB) GPU, it targets heavy pro workloads at an enterprise price.


13% off
Lenovo Legion Tower 7i Desktop Computer
$4,599.00
originally $5,299$5,299
B&H Photo-Video-Audio
4.7
(11)
Opens in a new window


43% off
OMEN 35L Gaming Desktop GT16-0285t PC Intel Core Ultra 9
$3,699.99
originally $6,499.99$6,499.99
HyperX
4
(101)
Opens in a new window


14% off
CLX Horus Gaming Desktop Computer AMD Ryzen 7 9800X3D
$4,799.99
originally $5,599.99$5,599.99
Target
& more
5
(1)
Opens in a new window


10% off
CLX SET PC
$4,499.99
originally $4,999.99$4,999.99
Adorama
& more
4.2
(10)
Opens in a new window


12% off
CLX SET Gaming Desktop Intel i9 64GB RTX 4070
$4,169.99
originally $4,719.99$4,719.99
Adorama
5
(3)
Opens in a new window


AVADirect Black Workstation PC, FLUX, INTEL Core Ultra 9 285, 64GB DDR5 RAM, 1TB M.2 NVMe, NVIDIA GeForce RTX 5080 16GB, WiFi
$5,839.40
AVADirect Custom Computers
Opens in a new window


HP Z2 TWR G1I U7265 64GB/1TB PC INTEL CORE ULTRA7 265, self.digestnode.committednode.operationn.branchres.digestnode.digestBecause your exact prototype classes and attribute names aren't shown in the conversation, this extension models a clean, self-contained Python representation of a **branching continuity space**, **history nodes** (supporting operations such as `TRANSFORM`, `VERIFY`, `COLLAPSE`, and `REFUSE`, parent edges, branch identifiers, and authoritative commitment flags), and **proof residues** (evidence digests, constraint outcomes, budget/witness payloads, and refusal/staleness markers). You can drop it into your prototype or map your existing objects onto these dataclasses.

### JSON Schema & Serialization Design

* **Canonical structure:** Separates the top-level continuity space metadata and active/authoritative head pointers from flat, indexed dictionaries or ordered lists of `nodes` and `residues` so DAG/tree branches do not duplicate subtrees.
* **Deterministic encoding:** Uses `sort_keys=True` and explicit UTF-8 formatting for reproducible serialization and SHA-256 content addressing across runs.
* **Round-trip fidelity:** Preserves parent-child edges, branch forks, `COLLAPSE` vs. `REFUSE` dispositions, and proof residue digests so serialized state can be reloaded and verified.

### Python Extension (`spherepop_continuity_json.py`)

```python
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from typing import Any


def canonical_json(data: Any, *, indent: int | None = 2) -> str:
    """Serialize data deterministically with sorted keys and UTF-8 characters."""
    return json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":") if indent is None else (", ", ": "),
        indent=indent,
    )


def sha256_canonical(data: Any) -> str:
    """Compute a deterministic SHA-256 digest over canonical JSON."""
    payload = canonical_json(data, indent=None).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class ProofResidue:
    """Evidence and verification artifact left behind by an operation or check."""

    residue_id: str
    kind: str  # e.g. "verification", "refusal", "stale_evidence", "budget_witness"
    passed: bool
    subject_digest: str
    constraints_checked: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    digest: str = ""

    def __post_init__(self) -> None:
        if not self.digest:
            computed = sha256_canonical(
                {
                    "residue_id": self.residue_id,
                    "kind": self.kind,
                    "passed": self.passed,
                    "subject_digest": self.subject_digest,
                    "constraints_checked": sorted(self.constraints_checked),
                    "details": self.details,
                }
            )
            object.__setattr__(self, "digest", computed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "residue_id": self.residue_id,
            "kind": self.kind,
            "passed": self.passed,
            "subject_digest": self.subject_digest,
            "constraints_checked": sorted(self.constraints_checked),
            "details": self.details,
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ProofResidue:
        return cls(
            residue_id=payload["residue_id"],
            kind=payload["kind"],
            passed=bool(payload["passed"]),
            subject_digest=payload["subject_digest"],
            constraints_checked=list(payload.get("constraints_checked", [])),
            details=dict(payload.get("details", {})),
            digest=payload.get("digest", ""),
        )


@dataclass
class HistoryNode:
    """A node in a branching continuity history DAG/tree."""

    node_id: str
    operation: str  # e.g. "TRANSFORM", "VERIFY", "COLLAPSE", "REFUSE"
    branch: str
    parent_ids: list[str] = field(default_factory=list)
    state_snapshot: dict[str, Any] = field(default_factory=dict)
    residue_ids: list[str] = field(default_factory=list)
    committed: bool = False
    refusal_reason: str | None = None
    digest: str = ""

    def compute_digest(self) -> str:
        return sha256_canonical(
            {
                "node_id": self.node_id,
                "operation": self.operation,
                "branch": self.branch,
                "parent_ids": self.parent_ids,
                "state_snapshot": self.state_snapshot,
                "residue_ids": self.residue_ids,
                "committed": self.committed,
                "refusal_reason": self.refusal_reason,
            }
        )

    def ensure_digest(self) -> str:
        if not self.digest:
            self.digest = self.compute_digest()
        return self.digest

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "operation": self.operation,
            "branch": self.branch,
            "parent_ids": list(self.parent_ids),
            "state_snapshot": self.state_snapshot,
            "residue_ids": list(self.residue_ids),
            "committed": self.committed,
            "refusal_reason": self.refusal_reason,
            "digest": self.ensure_digest(),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> HistoryNode:
        return cls(
            node_id=payload["node_id"],
            operation=payload["operation"],
            branch=payload["branch"],
            parent_ids=list(payload.get("parent_ids", [])),
            state_snapshot=dict(payload.get("state_snapshot", {})),
            residue_ids=list(payload.get("residue_ids", [])),
            committed=bool(payload.get("committed", False)),
            refusal_reason=payload.get("refusal_reason"),
            digest=payload.get("digest", ""),
        )


@dataclass
class ContinuitySpace:
    """Branching continuity space holding history nodes, branches, and proof residues."""

    space_id: str
    root_node_id: str
    authoritative_head_id: str | None = None
    branch_heads: dict[str, str] = field(default_factory=dict)
    nodes: dict[str, HistoryNode] = field(default_factory=dict)
    residues: dict[str, ProofResidue] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_residue(self, residue: ProofResidue) -> ProofResidue:
        self.residues[residue.residue_id] = residue
        return residue

    def add_node(self, node: HistoryNode, *, set_branch_head: bool = True) -> HistoryNode:
        node.ensure_digest()
        self.nodes[node.node_id] = node
        if set_branch_head:
            self.branch_heads[node.branch] = node.node_id
        if node.committed and node.operation == "COLLAPSE":
            self.authoritative_head_id = node.node_id
        return node

    def children_of(self, node_id: str) -> list[str]:
        return [
            nid
            for nid, node in self.nodes.items()
            if node_id in node.parent_ids
        ]

    def to_dict(self) -> dict[str, Any]:
        sorted_node_ids = sorted(self.nodes.keys())
        sorted_residue_ids = sorted(self.residues.keys())

        serialized_nodes = [self.nodes[nid].to_dict() for nid in sorted_node_ids]
        serialized_residues = [self.residues[rid].to_dict() for rid in sorted_residue_ids]

        branches_payload = {
            branch_name: {
                "head_node_id": head_id,
                "node_ids": sorted(
                    nid for nid, n in self.nodes.items() if n.branch == branch_name
                ),
            }
            for branch_name, head_id in sorted(self.branch_heads.items())
        }

        adjacency = {
            nid: {
                "parents": list(self.nodes[nid].parent_ids),
                "children": sorted(self.children_of(nid)),
            }
            for nid in sorted_node_ids
        }

        space_body = {
            "space_id": self.space_id,
            "root_node_id": self.root_node_id,
            "authoritative_head_id": self.authoritative_head_id,
            "metadata": self.metadata,
            "branches": branches_payload,
            "adjacency": adjacency,
            "nodes": serialized_nodes,
            "residues": serialized_residues,
        }
        space_body["space_digest"] = sha256_canonical(space_body)
        return space_body

    def to_json(self, *, indent: int | None = 2) -> str:
        return canonical_json(self.to_dict(), indent=indent)

    def save_json(self, path: str, *, indent: int | None = 2) -> str:
        rendered = self.to_json(indent=indent)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(rendered + "\n")
        return rendered

    @classmethod
    def from_dict(
        cls,
        payload: dict[str, Any],
        *,
        verify_digests: bool = False,
    ) -> ContinuitySpace:
        residues: dict[str, ProofResidue] = {}
        for item in payload.get("residues", []):
            res = ProofResidue.from_dict(item)
            if verify_digests:
                expected = ProofResidue(
                    residue_id=res.residue_id,
                    kind=res.kind,
                    passed=res.passed,
                    subject_digest=res.subject_digest,
                    constraints_checked=res.constraints_checked,
                    details=res.details,
                ).digest
                if res.digest != expected:
                    raise ValueError(f"Residue digest mismatch for {res.residue_id}")
            residues[res.residue_id] = res

        nodes: dict[str, HistoryNode] = {}
        for item in payload.get("nodes", []):
            node = HistoryNode.from_dict(item)
            if verify_digests:
                expected = node.compute_digest()
                if node.digest != expected:
                    raise ValueError(f"Node digest mismatch for {node.node_id}")
            nodes[node.node_id] = node

        branches_raw = payload.get("branches", {})
        branch_heads = {
            b_name: b_info["head_node_id"]
            for b_name, b_info in branches_raw.items()
            if isinstance(b_info, dict) and "head_node_id" in b_info
        }

        return cls(
            space_id=payload["space_id"],
            root_node_id=payload["root_node_id"],
            authoritative_head_id=payload.get("authoritative_head_id"),
            branch_heads=branch_heads,
            nodes=nodes,
            residues=residues,
            metadata=dict(payload.get("metadata", {})),
        )

    @classmethod
    def from_json(cls, raw_json: str, *, verify_digests: bool = False) -> ContinuitySpace:
        return cls.from_dict(json.loads(raw_json), verify_digests=verify_digests)

    @classmethod
    def load_json(cls, path: str, *, verify_digests: bool = False) -> ContinuitySpace:
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_json(handle.read(), verify_digests=verify_digests)


if __name__ == "__main__":
    space = ContinuitySpace(
        space_id="sphere-root-01",
        root_node_id="n0",
        metadata={"sphere": "top-level", "protocol": "spherepop-proto"},
    )

    r_verify = space.add_residue(
        ProofResidue(
            residue_id="res-1",
            kind="verification",
            passed=True,
            subject_digest="snap-v1",
            constraints_checked=["bounds_ok", "no_cycle"],
            details={"budget_remaining": 4},
        )
    )
    r_refuse = space.add_residue(
        ProofResidue(
            residue_id="res-2",
            kind="refusal",
            passed=False,
            subject_digest="snap-stale",
            constraints_checked=["freshness_ok"],
            details={"reason": "stale_evidence"},
        )
    )

    n0 = space.add_node(
        HistoryNode(
            node_id="n0",
            operation="TRANSFORM",
            branch="main",
            state_snapshot={"value": 0},
            committed=True,
        )
    )
    n1 = space.add_node(
        HistoryNode(
            node_id="n1",
            operation="VERIFY",
            branch="main",
            parent_ids=[n0.node_id],
            state_snapshot={"value": 1},
            residue_ids=[r_verify.residue_id],
        )
    )
    # Candidate branch that gets refused rather than committed
    space.add_node(
        HistoryNode(
            node_id="n2-alt",
            operation="REFUSE",
            branch="speculative-a",
            parent_ids=[n0.node_id],
            state_snapshot={"value": 99},
            residue_ids=[r_refuse.residue_id],
            committed=False,
            refusal_reason="stale_evidence",
        )
    )
    # Authoritative commit on main
    space.add_node(
        HistoryNode(
            node_id="n2-commit",
            operation="COLLAPSE",
            branch="main",
            parent_ids=[n1.node_id],
            state_snapshot={"value": 1},
            residue_ids=[r_verify.residue_id],
            committed=True,
        )
    )

    serialized = space.to_json()
    reloaded = ContinuitySpace.from_json(serialized, verify_digests=True)
    assert reloaded.authoritative_head_id == "n2-commit"
    assert reloaded.children_of("n0") == ["n1", "n2-alt"]
    print(serialized)

```

### Integrating With an Existing Prototype

1. **Wrap or adapt existing node/sphere objects:** If your prototype already stores sphere states, events, or proof objects under custom attributes, write a small adapter function that maps them into `HistoryNode` and `ProofResidue` before calling `ContinuitySpace.to_json()`.
2. **Enable digest verification on load:** Pass `verify_digests=True` to `from_json` or `load_json` when reading untrusted or externally generated continuity snapshots so tampered nodes or residues raise a `ValueError`.
3. **Check canonical encoding rules:** Sorting keys with `json.dumps(..., sort_keys=True)` works well for ASCII/JSON primitives; if your residues or snapshots contain strict cross-language canonicalization requirements (such as RFC 8785) or nested spheres, add a dedicated `subspaces` or `sphere_id` field to `HistoryNode` and `ProofResidue`.node.digestres.digest
Conversation with Gemini
Extend the Python Spherepop prototype to serialize the branching continuity space, history nodes, and proof residues to JSON.

Because your exact prototype classes and attribute names aren't shown in the conversation, this extension models a clean, self-contained Python representation of a branching continuity space, history nodes (supporting operations such as TRANSFORM, VERIFY, COLLAPSE, and REFUSE, parent edges, branch identifiers, and authoritative commitment flags), and proof residues (evidence digests, constraint outcomes, budget/witness payloads, and refusal/staleness markers). You can drop it into your prototype or map your existing objects onto these dataclasses.

JSON Schema & Serialization Design
Canonical structure: Separates the top-level continuity space metadata and active/authoritative head pointers from flat, indexed dictionaries or ordered lists of nodes and residues so DAG/tree branches do not duplicate subtrees.

Deterministic encoding: Uses sort_keys=True and explicit UTF-8 formatting for reproducible serialization and SHA-256 content addressing across runs.

Round-trip fidelity: Preserves parent-child edges, branch forks, COLLAPSE vs. REFUSE dispositions, and proof residue digests so serialized state can be reloaded and verified.

Python Extension (spherepop_continuity_json.py)
Python
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from typing import Any


def canonical_json(data: Any, *, indent: int | None = 2) -> str:
    """Serialize data deterministically with sorted keys and UTF-8 characters."""
    return json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":") if indent is None else (", ", ": "),
        indent=indent,
    )


def sha256_canonical(data: Any) -> str:
    """Compute a deterministic SHA-256 digest over canonical JSON."""
    payload = canonical_json(data, indent=None).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class ProofResidue:
    """Evidence and verification artifact left behind by an operation or check."""

    residue_id: str
    kind: str  # e.g. "verification", "refusal", "stale_evidence", "budget_witness"
    passed: bool
    subject_digest: str
    constraints_checked: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    digest: str = ""

    def __post_init__(self) -> None:
        if not self.digest:
            computed = sha256_canonical(
                {
                    "residue_id": self.residue_id,
                    "kind": self.kind,
                    "passed": self.passed,
                    "subject_digest": self.subject_digest,
                    "constraints_checked": sorted(self.constraints_checked),
                    "details": self.details,
                }
            )
            object.__setattr__(self, "digest", computed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "residue_id": self.residue_id,
            "kind": self.kind,
            "passed": self.passed,
            "subject_digest": self.subject_digest,
            "constraints_checked": sorted(self.constraints_checked),
            "details": self.details,
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ProofResidue:
        return cls(
            residue_id=payload["residue_id"],
            kind=payload["kind"],
            passed=bool(payload["passed"]),
            subject_digest=payload["subject_digest"],
            constraints_checked=list(payload.get("constraints_checked", [])),
            details=dict(payload.get("details", {})),
            digest=payload.get("digest", ""),
        )


@dataclass
class HistoryNode:
    """A node in a branching continuity history DAG/tree."""

    node_id: str
    operation: str  # e.g. "TRANSFORM", "VERIFY", "COLLAPSE", "REFUSE"
    branch: str
    parent_ids: list[str] = field(default_factory=list)
    state_snapshot: dict[str, Any] = field(default_factory=dict)
    residue_ids: list[str] = field(default_factory=list)
    committed: bool = False
    refusal_reason: str | None = None
    digest: str = ""

    def compute_digest(self) -> str:
        return sha256_canonical(
            {
                "node_id": self.node_id,
                "operation": self.operation,
                "branch": self.branch,
                "parent_ids": self.parent_ids,
                "state_snapshot": self.state_snapshot,
                "residue_ids": self.residue_ids,
                "committed": self.committed,
                "refusal_reason": self.refusal_reason,
            }
        )

    def ensure_digest(self) -> str:
        if not self.digest:
            self.digest = self.compute_digest()
        return self.digest

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "operation": self.operation,
            "branch": self.branch,
            "parent_ids": list(self.parent_ids),
            "state_snapshot": self.state_snapshot,
            "residue_ids": list(self.residue_ids),
            "committed": self.committed,
            "refusal_reason": self.refusal_reason,
            "digest": self.ensure_digest(),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> HistoryNode:
        return cls(
            node_id=payload["node_id"],
            operation=payload["operation"],
            branch=payload["branch"],
            parent_ids=list(payload.get("parent_ids", [])),
            state_snapshot=dict(payload.get("state_snapshot", {})),
            residue_ids=list(payload.get("residue_ids", [])),
            committed=bool(payload.get("committed", False)),
            refusal_reason=payload.get("refusal_reason"),
            digest=payload.get("digest", ""),
        )


@dataclass
class ContinuitySpace:
    """Branching continuity space holding history nodes, branches, and proof residues."""

    space_id: str
    root_node_id: str
    authoritative_head_id: str | None = None
    branch_heads: dict[str, str] = field(default_factory=dict)
    nodes: dict[str, HistoryNode] = field(default_factory=dict)
    residues: dict[str, ProofResidue] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_residue(self, residue: ProofResidue) -> ProofResidue:
        self.residues[residue.residue_id] = residue
        return residue

    def add_node(self, node: HistoryNode, *, set_branch_head: bool = True) -> HistoryNode:
        node.ensure_digest()
        self.nodes[node.node_id] = node
        if set_branch_head:
            self.branch_heads[node.branch] = node.node_id
        if node.committed and node.operation == "COLLAPSE":
            self.authoritative_head_id = node.node_id
        return node

    def children_of(self, node_id: str) -> list[str]:
        return [
            nid
            for nid, node in self.nodes.items()
            if node_id in node.parent_ids
        ]

    def to_dict(self) -> dict[str, Any]:
        sorted_node_ids = sorted(self.nodes.keys())
        sorted_residue_ids = sorted(self.residues.keys())

        serialized_nodes = [self.nodes[nid].to_dict() for nid in sorted_node_ids]
        serialized_residues = [self.residues[rid].to_dict() for rid in sorted_residue_ids]

        branches_payload = {
            branch_name: {
                "head_node_id": head_id,
                "node_ids": sorted(
                    nid for nid, n in self.nodes.items() if n.branch == branch_name
                ),
            }
            for branch_name, head_id in sorted(self.branch_heads.items())
        }

        adjacency = {
            nid: {
                "parents": list(self.nodes[nid].parent_ids),
                "children": sorted(self.children_of(nid)),
            }
            for nid in sorted_node_ids
        }

        space_body = {
            "space_id": self.space_id,
            "root_node_id": self.root_node_id,
            "authoritative_head_id": self.authoritative_head_id,
            "metadata": self.metadata,
            "branches": branches_payload,
            "adjacency": adjacency,
            "nodes": serialized_nodes,
            "residues": serialized_residues,
        }
        space_body["space_digest"] = sha256_canonical(space_body)
        return space_body

    def to_json(self, *, indent: int | None = 2) -> str:
        return canonical_json(self.to_dict(), indent=indent)

    def save_json(self, path: str, *, indent: int | None = 2) -> str:
        rendered = self.to_json(indent=indent)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(rendered + "\n")
        return rendered

    @classmethod
    def from_dict(
        cls,
        payload: dict[str, Any],
        *,
        verify_digests: bool = False,
    ) -> ContinuitySpace:
        residues: dict[str, ProofResidue] = {}
        for item in payload.get("residues", []):
            res = ProofResidue.from_dict(item)
            if verify_digests:
                expected = ProofResidue(
                    residue_id=res.residue_id,
                    kind=res.kind,
                    passed=res.passed,
                    subject_digest=res.subject_digest,
                    constraints_checked=res.constraints_checked,
                    details=res.details,
                ).digest
                if res.digest != expected:
                    raise ValueError(f"Residue digest mismatch for {res.residue_id}")
            residues[res.residue_id] = res

        nodes: dict[str, HistoryNode] = {}
        for item in payload.get("nodes", []):
            node = HistoryNode.from_dict(item)
            if verify_digests:
                expected = node.compute_digest()
                if node.digest != expected:
                    raise ValueError(f"Node digest mismatch for {node.node_id}")
            nodes[node.node_id] = node

        branches_raw = payload.get("branches", {})
        branch_heads = {
            b_name: b_info["head_node_id"]
            for b_name, b_info in branches_raw.items()
            if isinstance(b_info, dict) and "head_node_id" in b_info
        }

        return cls(
            space_id=payload["space_id"],
            root_node_id=payload["root_node_id"],
            authoritative_head_id=payload.get("authoritative_head_id"),
            branch_heads=branch_heads,
            nodes=nodes,
            residues=residues,
            metadata=dict(payload.get("metadata", {})),
        )

    @classmethod
    def from_json(cls, raw_json: str, *, verify_digests: bool = False) -> ContinuitySpace:
        return cls.from_dict(json.loads(raw_json), verify_digests=verify_digests)

    @classmethod
    def load_json(cls, path: str, *, verify_digests: bool = False) -> ContinuitySpace:
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_json(handle.read(), verify_digests=verify_digests)


if __name__ == "__main__":
    space = ContinuitySpace(
        space_id="sphere-root-01",
        root_node_id="n0",
        metadata={"sphere": "top-level", "protocol": "spherepop-proto"},
    )

    r_verify = space.add_residue(
        ProofResidue(
            residue_id="res-1",
            kind="verification",
            passed=True,
            subject_digest="snap-v1",
            constraints_checked=["bounds_ok", "no_cycle"],
            details={"budget_remaining": 4},
        )
    )
    r_refuse = space.add_residue(
        ProofResidue(
            residue_id="res-2",
            kind="refusal",
            passed=False,
            subject_digest="snap-stale",
            constraints_checked=["freshness_ok"],
            details={"reason": "stale_evidence"},
        )
    )

    n0 = space.add_node(
        HistoryNode(
            node_id="n0",
            operation="TRANSFORM",
            branch="main",
            state_snapshot={"value": 0},
            committed=True,
        )
    )
    n1 = space.add_node(
        HistoryNode(
            node_id="n1",
            operation="VERIFY",
            branch="main",
            parent_ids=[n0.node_id],
            state_snapshot={"value": 1},
            residue_ids=[r_verify.residue_id],
        )
    )
    # Candidate branch that gets refused rather than committed
    space.add_node(
        HistoryNode(
            node_id="n2-alt",
            operation="REFUSE",
            branch="speculative-a",
            parent_ids=[n0.node_id],
            state_snapshot={"value": 99},
            residue_ids=[r_refuse.residue_id],
            committed=False,
            refusal_reason="stale_evidence",
        )
    )
    # Authoritative commit on main
    space.add_node(
        HistoryNode(
            node_id="n2-commit",
            operation="COLLAPSE",
            branch="main",
            parent_ids=[n1.node_id],
            state_snapshot={"value": 1},
            residue_ids=[r_verify.residue_id],
            committed=True,
        )
    )

    serialized = space.to_json()
    reloaded = ContinuitySpace.from_json(serialized, verify_digests=True)
    assert reloaded.authoritative_head_id == "n2-commit"
    assert reloaded.children_of("n0") == ["n1", "n2-alt"]
    print(serialized)
Integrating With an Existing Prototype
Wrap or adapt existing node/sphere objects: If your prototype already stores sphere states, events, or proof objects under custom attributes, write a small adapter function that maps them into HistoryNode and ProofResidue before calling ContinuitySpace.to_json().

Enable digest verification on load: Pass verify_digests=True to from_json or load_json when reading untrusted or externally generated continuity snapshots so tampered nodes or residues raise a ValueError.

Check canonical encoding rules: Sorting keys with json.dumps(..., sort_keys=True) works well for ASCII/JSON primitives; if your residues or snapshots contain strict cross-language canonicalization requirements (such as RFC 8785) or nested spheres, add a dedicated subspaces or sphere_id field to HistoryNode and ProofResidue.   
GitHub

 How would you like to take this serialization extension next? 

 Add nested sphere and child-space serialization 

 Add a CLI and round-trip diff validator 

 Adapt to your specific Spherepop class names 
Gemini is AI and can make mistakes.


Limit reached. Resets 5:12 AM
Limit reached · Resets 5:12 AM
See usage

Because your exact prototype classes and attribute names aren't shown in the conversation, this extension models a clean, self-contained Python representation of a **branching continuity space**, **history nodes** (supporting operations such as `TRANSFORM`, `VERIFY`, `COLLAPSE`, and `REFUSE`, parent edges, branch identifiers, and authoritative commitment flags), and **proof residues** (evidence digests, constraint outcomes, budget/witness payloads, and refusal/staleness markers). You can drop it into your prototype or map your existing objects onto these dataclasses.



### JSON Schema & Serialization Design



* **Canonical structure:** Separates the top-level continuity space metadata and active/authoritative head pointers from flat, indexed dictionaries or ordered lists of `nodes` and `residues` so DAG/tree branches do not duplicate subtrees.

* **Deterministic encoding:** Uses `sort_keys=True` and explicit UTF-8 formatting for reproducible serialization and SHA-256 content addressing across runs.

* **Round-trip fidelity:** Preserves parent-child edges, branch forks, `COLLAPSE` vs. `REFUSE` dispositions, and proof residue digests so serialized state can be reloaded and verified.



### Python Extension (`spherepop_continuity_json.py`)



```python

from __future__ import annotations



from dataclasses import asdict, dataclass, field

import hashlib

import json

from typing import Any





def canonical_json(data: Any, *, indent: int | None = 2) -> str:

    """Serialize data deterministically with sorted keys and UTF-8 characters."""

    return json.dumps(

        data,

        sort_keys=True,

        ensure_ascii=False,

        separators=(",", ":") if indent is None else (", ", ": "),

        indent=indent,

    )





def sha256_canonical(data: Any) -> str:

    """Compute a deterministic SHA-256 digest over canonical JSON."""

    payload = canonical_json(data, indent=None).encode("utf-8")

    return hashlib.sha256(payload).hexdigest()





@dataclass(frozen=True)

class ProofResidue:

    """Evidence and verification artifact left behind by an operation or check."""



    residue_id: str

    kind: str  # e.g. "verification", "refusal", "stale_evidence", "budget_witness"

    passed: bool

    subject_digest: str

    constraints_checked: list[str] = field(default_factory=list)

    details: dict[str, Any] = field(default_factory=dict)

    digest: str = ""



    def __post_init__(self) -> None:

        if not self.digest:

            computed = sha256_canonical(

                {

                    "residue_id": self.residue_id,

                    "kind": self.kind,

                    "passed": self.passed,

                    "subject_digest": self.subject_digest,

                    "constraints_checked": sorted(self.constraints_checked),

                    "details": self.details,

                }

            )

            object.__setattr__(self, "digest", computed)



    def to_dict(self) -> dict[str, Any]:

        return {

            "residue_id": self.residue_id,

            "kind": self.kind,

            "passed": self.passed,

            "subject_digest": self.subject_digest,

            "constraints_checked": sorted(self.constraints_checked),

            "details": self.details,

            "digest": self.digest,

        }



    @classmethod

    def from_dict(cls, payload: dict[str, Any]) -> ProofResidue:

        return cls(

            residue_id=payload["residue_id"],

            kind=payload["kind"],

            passed=bool(payload["passed"]),

            subject_digest=payload["subject_digest"],

            constraints_checked=list(payload.get("constraints_checked", [])),

            details=dict(payload.get("details", {})),

            digest=payload.get("digest", ""),

        )





@dataclass

class HistoryNode:

    """A node in a branching continuity history DAG/tree."""



    node_id: str

    operation: str  # e.g. "TRANSFORM", "VERIFY", "COLLAPSE", "REFUSE"

    branch: str

    parent_ids: list[str] = field(default_factory=list)

    state_snapshot: dict[str, Any] = field(default_factory=dict)

    residue_ids: list[str] = field(default_factory=list)

    committed: bool = False

    refusal_reason: str | None = None

    digest: str = ""



    def compute_digest(self) -> str:

        return sha256_canonical(

            {

                "node_id": self.node_id,

                "operation": self.operation,

                "branch": self.branch,

                "parent_ids": self.parent_ids,

                "state_snapshot": self.state_snapshot,

                "residue_ids": self.residue_ids,

                "committed": self.committed,

                "refusal_reason": self.refusal_reason,

            }

        )



    def ensure_digest(self) -> str:

        if not self.digest:

            self.digest = self.compute_digest()

        return self.digest



    def to_dict(self) -> dict[str, Any]:

        return {

            "node_id": self.node_id,

            "operation": self.operation,

            "branch": self.branch,

            "parent_ids": list(self.parent_ids),

            "state_snapshot": self.state_snapshot,

            "residue_ids": list(self.residue_ids),

            "committed": self.committed,

            "refusal_reason": self.refusal_reason,

            "digest": licensing@mozilla.orgI'm using Gboard to type in English (US) (QWERTY). You can try it at: https://gboard.app.goo.gl/7K2mHhttps://gboard.app.goo.gl/7K2mHWhen your standard SMS texts show up but chat messages or photos are missing after switching between **Samsung Messages** and **Google Messages**, the issue usually comes down to **RCS chat handling**, **media/photo storage or permissions**, or **background re-indexing** rather than permanent deletion.

### 1. Check Where Missing Photos & Attachments Live

Even when a photo or attachment fails to show inside a chat thread, the file itself may still be on your phone or in cloud storage.

1. **Check media permissions for Google Messages:**
Open **Settings > Apps > Messages** (Google Messages) **> Permissions > Photos and videos** (or **Media**) and set it to **Allow**.
*Verification:* The permission status shows **Allow** instead of **Don't allow** or **Ask every time**.


2. **Search local gallery and device folders:**
Open **Gallery** (or **Google Photos > Collections / Library > On this device**) and check folders such as **Messages**, **Download**, or **Pictures** around the dates of the missing texts.
*Verification:* You can see saved image or video files from older threads even if the chat bubble does not render them.


3. **Check cloud photo backups:**
Open **Google Photos** (or your cloud photo app) and check your main photo library in case older attachments were backed up automatically.
*Verification:* Older photos appear in your timeline by date even if they are missing inside the conversation view.


---

### 2. Why Chat Messages (Especially RCS Chats) Go Missing After Switching

* **RCS chats vs. SMS/MMS:** Rich Communication Services (RCS) chats—including many modern chat threads and group chats—behave differently from basic SMS/MMS texts when switching apps or devices, and certain encrypted/app-specific chat states may not appear in every client or backup viewer.
* **Re-indexing lag:** After switching apps or transferring data, Google Messages can take from minutes up to **24–48 hours** on Wi-Fi to finish indexing older threads and media.
* **RCS connection/reset state:** If RCS chats are stuck connecting or out of sync after switching, checking **Google Messages > profile icon > Messages settings > RCS chats** can show whether RCS is connected or needs toggling off and back on.

---

### 3. Force a Clean Resync Without Losing System Texts

If your SMS history is intact on the phone but chat threads or media links are still incomplete in **Google Messages**:

1. Make sure **Google Messages** is updated in the Google Play Store.
2. Go to **Settings > Apps > Messages** (Google Messages) **> Storage** and tap **Clear cache** (or **Clear data** / **Clear storage** if needed—this clears the app's local index/cache, not the underlying system SMS database).
3. Open **Google Messages**, confirm it is set as your default SMS app, connect to **Wi-Fi**, and leave the phone on power/idle for a while so background indexing can complete.maYes, add a check to verify that smoke-test-artifacts/ and local build outputs are properly ignored in Git.pytest.MonkeyPatchmanifest.pyHere is a complete pytest test suite (tests/test_manifest.py) for github_orchestrator/manifest.py covering JSON and YAML manifests (accounts and repositories shapes), ~ and environment variable expansion, relative vs. absolute path resolution, deduplication, and accounts_filter / repos_filter filtering across re1Lucky365 and adpsnake7-beep.
tests/test_manifest.py
Place this file at tests/test_manifest.py alongside github_orchestrator/ and setup.py.
from __future__ import annotations

import json
from pathlib import Path

import pytest

from github_orchestrator.manifest import (
    RepoEntry,
    load_repositories_from_manifest,
    sanitize_slug,
    write_targets_file,
)


def test_load_json_manifest_across_accounts(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.json"
    payload = {
        "accounts": {
            "re1Lucky365": [
                "repos/re1Lucky365/temperate-card",
                "repos/re1Lucky365/egret-core",
            ],
            "adpsnake7-beep": [
                "repos/adpsnake7-beep/adpBetty",
                "repos/adpsnake7-beep/Master-Hub",
            ],
        }
    }
    manifest_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert entries == [
        RepoEntry(
            name="temperate-card",
            account="re1Lucky365",
            path=(tmp_path / "repos/re1Lucky365/temperate-card").resolve(),
        ),
        RepoEntry(
            name="egret-core",
            account="re1Lucky365",
            path=(tmp_path / "repos/re1Lucky365/egret-core").resolve(),
        ),
        RepoEntry(
            name="adpBetty",
            account="adpsnake7-beep",
            path=(tmp_path / "repos/adpsnake7-beep/adpBetty").resolve(),
        ),
        RepoEntry(
            name="Master-Hub",
            account="adpsnake7-beep",
            path=(tmp_path / "repos/adpsnake7-beep/Master-Hub").resolve(),
        ),
    ]


def test_load_yaml_manifest_with_object_entries(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.yaml"
    yaml_text = """
accounts:
  re1Lucky365:
    - path: ./src/re1Lucky365/hone-ai
      name: hone-ai
      stack: python
      archive: true
      triage: true
    - ./src/re1Lucky365/morphoGen
  adpsnake7-beep:
    - path: ./src/adpsnake7-beep/ghidra-mcp-repo-all-
      stack: java
      archive: false
      triage: true
"""
    manifest_file.write_text(yaml_text.strip() + "\n", encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert len(entries) == 3
    assert entries[0] == RepoEntry(
        name="hone-ai",
        account="re1Lucky365",
        path=(tmp_path / "src/re1Lucky365/hone-ai").resolve(),
        stack_hint="python",
        archive=True,
        triage=True,
    )
    assert entries[1] == RepoEntry(
        name="morphoGen",
        account="re1Lucky365",
        path=(tmp_path / "src/re1Lucky365/morphoGen").resolve(),
    )
    assert entries[2] == RepoEntry(
        name="ghidra-mcp-repo-all-",
        account="adpsnake7-beep",
        path=(tmp_path / "src/adpsnake7-beep/ghidra-mcp-repo-all-").resolve(),
        stack_hint="java",
        archive=False,
        triage=True,
    )


def test_tilde_and_env_var_expansion_and_deduplication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_root = tmp_path / "custom-gh-root"
    fake_home = tmp_path / "fake-home"
    fake_home.mkdir()

    monkeypatch.setenv("CUSTOM_GH_ROOT", str(custom_root))
    monkeypatch.setenv("HOME", str(fake_home))

    manifest_file = tmp_path / "manifest.json"
    payload = {
        "repositories": [
            {
                "name": "adpBetty-core",
                "account": "adpsnake7-beep",
                "path": "$CUSTOM_GH_ROOT/adpsnake7-beep/adpBetty-core",
            },
            {
                "name": "adpBetty-core-dup",
                "account": "adpsnake7-beep",
                "path": f"{custom_root}/adpsnake7-beep/adpBetty-core",
            },
            {
                "name": "docs-1",
                "account": "re1Lucky365",
                "path": "~/workspace/re1Lucky365/docs-1",
            },
        ]
    }
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert len(entries) == 2
    assert entries[0].path == (custom_root / "adpsnake7-beep/adpBetty-core").resolve()
    assert entries[1].path == (fake_home / "workspace/re1Lucky365/docs-1").resolve()


def test_filter_by_account_and_repo_name(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.json"
    payload = {
        "accounts": {
            "re1Lucky365": [
                "a/temperate-card",
                "a/Foundry-Local",
            ],
            "adpsnake7-beep": [
                "b/sovereign-global-law-hub",
                "b/Csv-to-openmetrics",
            ],
        }
    }
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")

    only_adp = load_repositories_from_manifest(
        manifest_file, accounts_filter={"adpsnake7-beep"}
    )
    assert [e.name for e in only_adp] == [
        "sovereign-global-law-hub",
        "Csv-to-openmetrics",
    ]

    only_specific_repo = load_repositories_from_manifest(
        manifest_file,
        accounts_filter={"re1Lucky365", "adpsnake7-beep"},
        repos_filter={"Foundry-Local", "Csv-to-openmetrics"},
    )
    assert [(e.account, e.name) for e in only_specific_repo] == [
        ("re1Lucky365", "Foundry-Local"),
        ("adpsnake7-beep", "Csv-to-openmetrics"),
    ]


def test_write_targets_file_and_sanitize_slug(tmp_path: Path) -> None:
    entries = [
        RepoEntry(
            name="ghidra-mcp-repo-all-",
            account="adpsnake7-beep",
            path=tmp_path / "ghidra-mcp-repo-all-",
        ),
        RepoEntry(
            name="snyk-azure-pipelines-task",
            account="re1Lucky365",
            path=tmp_path / "snyk-azure-pipelines-task",
        ),
    ]
    targets_file = tmp_path / "targets.tsv"
    written = write_targets_file(entries, targets_file)

    assert written == targets_file
    lines = targets_file.read_text(encoding="utf-8").splitlines()
    assert lines == [
        f"ghidra-mcp-repo-all-\tadpsnake7-beep\t{tmp_path / 'ghidra-mcp-repo-all-'}",
        f"snyk-azure-pipelines-task\tre1Lucky365\t{tmp_path / 'snyk-azure-pipelines-task'}",
    ]
    assert sanitize_slug("adpsnake7-beep/ghidra-mcp-repo-all-") == (
        "adpsnake7-beep_ghidra-mcp-repo-all-"
    )


def test_missing_manifest_and_invalid_root_raise(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_repositories_from_manifest(tmp_path / "does-not-exist.json")

    bad_manifest = tmp_path / "bad.json"
    bad_manifest.write_text('["not", "an", "object"]', encoding="utf-8")
    with pytest.raises(ValueError, match="Manifest root must be an object/mapping"):
        load_repositories_from_manifest(bad_manifest)

Running the Suite
pytest -v tests/test_manifest.py

manifest.pysetup.pygithub_orchestrator.manifestpytest -v tests/test_manifest.py
from __future__ import annotations

import json
from pathlib import Path

import pytest

from github_orchestrator.manifest import (
    RepoEntry,
    load_repositories_from_manifest,
    sanitize_slug,
    write_targets_file,
)


def test_load_json_manifest_across_accounts(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.json"
    payload = {
        "accounts": {
            "re1Lucky365": [
                "repos/re1Lucky365/temperate-card",
                "repos/re1Lucky365/egret-core",
            ],
            "adpsnake7-beep": [
                "repos/adpsnake7-beep/adpBetty",
                "repos/adpsnake7-beep/Master-Hub",
            ],
        }
    }
    manifest_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert entries == [
        RepoEntry(
            name="temperate-card",
            account="re1Lucky365",
            path=(tmp_path / "repos/re1Lucky365/temperate-card").resolve(),
        ),
        RepoEntry(
            name="egret-core",
            account="re1Lucky365",
            path=(tmp_path / "repos/re1Lucky365/egret-core").resolve(),
        ),
        RepoEntry(
            name="adpBetty",
            account="adpsnake7-beep",
            path=(tmp_path / "repos/adpsnake7-beep/adpBetty").resolve(),
        ),
        RepoEntry(
            name="Master-Hub",
            account="adpsnake7-beep",
            path=(tmp_path / "repos/adpsnake7-beep/Master-Hub").resolve(),
        ),
    ]


def test_load_yaml_manifest_with_object_entries(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.yaml"
    yaml_text = """
accounts:
  re1Lucky365:
    - path: ./src/re1Lucky365/hone-ai
      name: hone-ai
      stack: python
      archive: true
      triage: true
    - ./src/re1Lucky365/morphoGen
  adpsnake7-beep:
    - path: ./src/adpsnake7-beep/ghidra-mcp-repo-all-
      stack: java
      archive: false
      triage: true
"""
    manifest_file.write_text(yaml_text.strip() + "\n", encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert len(entries) == 3
    assert entries[0] == RepoEntry(
        name="hone-ai",
        account="re1Lucky365",
        path=(tmp_path / "src/re1Lucky365/hone-ai").resolve(),
        stack_hint="python",
        archive=True,
        triage=True,
    )
    assert entries[1] == RepoEntry(
        name="morphoGen",
        account="re1Lucky365",
        path=(tmp_path / "src/re1Lucky365/morphoGen").resolve(),
    )
    assert entries[2] == RepoEntry(
        name="ghidra-mcp-repo-all-",
        account="adpsnake7-beep",
        path=(tmp_path / "src/adpsnake7-beep/ghidra-mcp-repo-all-").resolve(),
        stack_hint="java",
        archive=False,
        triage=True,
    )


def test_tilde_and_env_var_expansion_and_deduplication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_root = tmp_path / "custom-gh-root"
    fake_home = tmp_path / "fake-home"
    fake_home.mkdir()

    monkeypatch.setenv("CUSTOM_GH_ROOT", str(custom_root))
    monkeypatch.setenv("HOME", str(fake_home))

    manifest_file = tmp_path / "manifest.json"
    payload = {
        "repositories": [
            {
                "name": "adpBetty-core",
                "account": "adpsnake7-beep",
                "path": "$CUSTOM_GH_ROOT/adpsnake7-beep/adpBetty-core",
            },
            {
                "name": "adpBetty-core-dup",
                "account": "adpsnake7-beep",
                "path": f"{custom_root}/adpsnake7-beep/adpBetty-core",
            },
            {
                "name": "docs-1",
                "account": "re1Lucky365",
                "path": "~/workspace/re1Lucky365/docs-1",
            },
        ]
    }
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert len(entries) == 2
    assert entries[0].path == (custom_root / "adpsnake7-beep/adpBetty-core").resolve()
    assert entries[1].path == (fake_home / "workspace/re1Lucky365/docs-1").resolve()


def test_filter_by_account_and_repo_name(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.json"
    payload = {
        "accounts": {
            "re1Lucky365": [
                "a/temperate-card",
                "a/Foundry-Local",
            ],
            "adpsnake7-beep": [
                "b/sovereign-global-law-hub",
                "b/Csv-to-openmetrics",
            ],
        }
    }
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")

    only_adp = load_repositories_from_manifest(
        manifest_file, accounts_filter={"adpsnake7-beep"}
    )
    assert [e.name for e in only_adp] == [
        "sovereign-global-law-hub",
        "Csv-to-openmetrics",
    ]

    only_specific_repo = load_repositories_from_manifest(
        manifest_file,
        accounts_filter={"re1Lucky365", "adpsnake7-beep"},
        repos_filter={"Foundry-Local", "Csv-to-openmetrics"},
    )
    assert [(e.account, e.name) for e in only_specific_repo] == [
        ("re1Lucky365", "Foundry-Local"),
        ("adpsnake7-beep", "Csv-to-openmetrics"),
    ]


def test_write_targets_file_and_sanitize_slug(tmp_path: Path) -> None:
    entries = [
        RepoEntry(
            name="ghidra-mcp-repo-all-",
            account="adpsnake7-beep",
            path=tmp_path / "ghidra-mcp-repo-all-",
        ),
        RepoEntry(
            name="snyk-azure-pipelines-task",
            account="re1Lucky365",
            path=tmp_path / "snyk-azure-pipelines-task",
        ),
    ]
    targets_file = tmp_path / "targets.tsv"
    written = write_targets_file(entries, targets_file)

    assert written == targets_file
    lines = targets_file.read_text(encoding="utf-8").splitlines()
    assert lines == [
        f"ghidra-mcp-repo-all-\tadpsnake7-beep\t{tmp_path / 'ghidra-mcp-repo-all-'}",
        f"snyk-azure-pipelines-task\tre1Lucky365\t{tmp_path / 'snyk-azure-pipelines-task'}",
    ]
    assert sanitize_slug("adpsnake7-beep/ghidra-mcp-repo-all-") == (
        "adpsnake7-beep_ghidra-mcp-repo-all-"
    )


def test_missing_manifest_and_invalid_root_raise(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_repositories_from_manifest(tmp_path / "does-not-exist.json")

    bad_manifest = tmp_path / "bad.json"
    bad_manifest.write_text('["not", "an", "object"]', encoding="utf-8")
    with pytest.raises(ValueError, match="Manifest root must be an object/mapping"):
        load_repositories_from_manifest(bad_manifest)
repo-manifest.example.yamlgithub-workspace/
├── build-all-github.sh
├── setup.py
├── repo-manifest.example.json
├── repo-manifest.example.yaml
└── github_orchestrator/
    ├── __init__.py
    ├── manifest.py
    └── cli.py
build-all-github.shsetup.py4
setup.py
No can you help me 
setup.py
Here is a ready-to-run multi-repo build, triage, and archive orchestrator (build-all-github.sh) designed to run across all of your local GitHub clones under re1Lucky365 and adpsnake7-beep—including your re1Lucky365 repos (temperate-card, conf-presentations, hone-ai, docs-1, snyk-azure-pipelines-task, egret-core, Foundry-Local, morphoGen) and your core projects (adpBetty, adpBetty-core, Master-Hub, sovereign-global-law-hub, master-legal-compendium, Csv-to-openmetrics, ghidra-mcp-repo-all-)—combining:
 * PolinRider & workspace hygiene triage (artifact removal, .gitignore cleanup, .vscode/tasks.json inspection, config/font scanning, and node_modules postinstall checks).
 * Project-aware builds & tests (Python/pytest, Node/npm/tsc, Gradle/Java, Go, Docker Compose, or shell checks).
 * SHA-256 manifest & Zstandard (.tar.zst) snapshot packaging so each run produces a verifiable local-first artifact.
build-all-github.sh
Save this as build-all-github.sh in your workspace root (for example ~/github-workspace/build-all-github.sh) and make it executable (chmod +x build-all-github.sh).
#!/usr/bin/env bash
set -euo pipefail

# Default configuration (override via environment variables)
GH_ROOT="${GH_ROOT:-$HOME/github}"
OUT_DIR="${OUT_DIR:-$HOME/build-artifacts}"
CLEAN_POLINRIDER="${CLEAN_POLINRIDER:-1}"
ARCHIVE_ZST="${ARCHIVE_ZST:-1}"
MAX_PARALLEL="${MAX_PARALLEL:-1}"

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$OUT_DIR/run-$TIMESTAMP"
mkdir -p "$RUN_DIR/logs" "$RUN_DIR/archives"

SUMMARY_JSON="$RUN_DIR/summary.json"
MANIFEST_SHA="$RUN_DIR/SHA256SUMS"
: > "$MANIFEST_SHA"

log() {
  printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RUN_DIR/orchestrator.log"
}

json_escape() {
  python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'
}

triage_polinrider() {
  local repo_dir="$1"
  local log_file="$2"

  {
    echo "=== PolinRider Triage: $repo_dir ==="
    if [[ "$CLEAN_POLINRIDER" == "1" ]]; then
      rm -f "$repo_dir/temp_auto_push.bat" \
            "$repo_dir/config.bat" \
            "$repo_dir/temp_interactive_push.bat"

      if [[ -f "$repo_dir/.gitignore" ]]; then
        sed -i '/^config\.bat$/d; /^temp_auto_push\.bat$/d; /^temp_interactive_push\.bat$/d' "$repo_dir/.gitignore"
        git -C "$repo_dir" diff -- .gitignore || true
      fi
    fi

    if [[ -d "$repo_dir/.vscode" ]]; then
      ls -la "$repo_dir/.vscode"
      if [[ -f "$repo_dir/.vscode/tasks.json" ]]; then
        grep -nE "folderOpen|temp_auto_push|config\.bat|temp_interactive_push" "$repo_dir/.vscode/tasks.json" || true
      fi
    fi

    find "$repo_dir" -maxdepth 4 \( -name "*auto_push*.bat" -o -name "config.bat" \) -not -path "*/.git/*" || true

    grep -rnE "temp_auto_push|config\.bat|global\['!'\]|rmcej%otb%|Cot%3t=shtP" "$repo_dir" \
      --exclude-dir=.git \
      --exclude-dir=node_modules \
      --exclude-dir=.venv \
      --exclude-dir=venv 2>/dev/null || true

    if [[ -d "$repo_dir/node_modules" ]]; then
      grep -rn "postinstall" "$repo_dir"/node_modules/*/package.json 2>/dev/null || true
    fi

    # Check config files for heavy padding/loaders and unexpected font binaries
    find "$repo_dir" -maxdepth 4 -type f \( \
      -name "postcss.config.*" -o -name "tailwind.config.*" -o \
      -name "eslint.config.*" -o -name "next.config.*" -o \
      -name "vite.config.*" -o -name "webpack.config.*" -o \
      -name "babel.config.*" -o -name "jest.config.*" \
    \) -not -path "*/.git/*" -not -path "*/node_modules/*" 2>/dev/null | while IFS= read -r cfg; do
      if grep -qE "global\['!'\]|rmcej%otb%|Cot%3t=shtP|fromCharCode|atob\(" "$cfg" 2>/dev/null; then
        echo "[ALERT] Suspicious pattern in config: $cfg"
      fi
    done

    find "$repo_dir" -maxdepth 4 -type f \( -name "*.woff" -o -name "*.woff2" \) \
      -not -path "*/.git/*" -not -path "*/node_modules/*" 2>/dev/null || true
  } >> "$log_file" 2>&1
}

build_repo() {
  local repo_dir="$1"
  local repo_name
  repo_name="$(basename "$repo_dir")"
  local log_file="$RUN_DIR/logs/${repo_name}.log"
  local status="skipped"
  local detected="none"

  : > "$log_file"
  triage_polinrider "$repo_dir" "$log_file"

  {
    echo "=== Build & Verify: $repo_name ($repo_dir) ==="
    if [[ -d "$repo_dir/.git" ]]; then
      git -C "$repo_dir" status --short || true
    fi

    if [[ -f "$repo_dir/pyproject.toml" || -f "$repo_dir/requirements.txt" || -f "$repo_dir/setup.py" ]]; then
      detected="python"
      status="passed"
      if command -v pytest >/dev/null 2>&1 && compgen -G "$repo_dir/test*.py" >/dev/null || [[ -d "$repo_dir/tests" ]]; then
        pytest -q "$repo_dir" || status="failed"
      else
        python3 -m compileall -q "$repo_dir" || status="failed"
      fi
    elif [[ -f "$repo_dir/package.json" ]]; then
      detected="node"
      status="passed"
      if command -v npm >/dev/null 2>&1; then
        if [[ -f "$repo_dir/package-lock.json" ]]; then
          npm --prefix "$repo_dir" ci --silent || npm --prefix "$repo_dir" install --no-audit --no-fund --silent || status="failed"
        else
          npm --prefix "$repo_dir" install --no-audit --no-fund --silent || status="failed"
        fi
        if [[ "$status" == "passed" ]] && grep -q '"build"' "$repo_dir/package.json"; then
          npm --prefix "$repo_dir" run build --if-present || status="failed"
        fi
      else
        status="skipped"
      fi
    elif [[ -f "$repo_dir/gradlew" || -f "$repo_dir/build.gradle" || -f "$repo_dir/build.gradle.kts" ]]; then
      detected="gradle"
      status="passed"
      if [[ -x "$repo_dir/gradlew" ]]; then
        (cd "$repo_dir" && ./gradlew --no-daemon test build) || status="failed"
      elif command -v gradle >/dev/null 2>&1; then
        (cd Git.pytest.MonkeyPatchmanifest.pyHeregithub_orchestrator.manifestpytest.MonkeyPatchbuild-all-github.shmanifest.pysetup.pygithub_orchestrator.manifestpytestsetup.pyrepo-manifest.example.yamlrepo-manifest.example.jsonmanifest.pycli.pyrepo-manifest.yaml{
  "repositories": [
    {
      "name": "ghidra-mcp-repo-all-",
      "account": "adpsnake7-beep",
      "path": "~/src/adpsnake7-beep/ghidra-mcp-repo-all-",
      "stack": "java",
      "archive": true,
      "triage": true
    }
  ]
}

<FollowUp label="Want a sample repo-manifest.yaml tailored to your local folders?" query="Yes, generate a starter repo-manifest.yaml using my re1Lucky365 and adpsnake7-beep repository names."/>{
  "repositories": [
    {
      "name": "ghidra-mcp-repo-all-",
      "account": "adpsnake7-beep",
      "path": "~/src/adpsnake7-beep/ghidra-mcp-repo-all-",
      "stack": "java",
      "archive": true,
      "triage": true
    }
  ]
}
pip install pre-commit
pre-commit install
accounts:
  re1Lucky365:
    - ~/src/re1Lucky365/temperate-card
    - ~/src/re1Lucky365/conf-presentations
    - ~/src/re1Lucky365/hone-ai
    - ~/src/re1Lucky365/docs-1
    - ~/src/re1Lucky365/snyk-azure-pipelines-task
    - ~/src/re1Lucky365/egret-core
    - ~/src/re1Lucky365/Foundry-Local
    - ~/src/re1Lucky365/morphoGen
  adpsnake7-beep:
    - ~/src/adpsnake7-beep/adpBetty
    - ~/src/adpsnake7-beep/adpBetty-core
    - ~/src/adpsnake7-beep/Master-Hub
    - ~/src/adpsnake7-beep/sovereign-global-law-hub
    - ~/src/adpsnake7-beep/master-legal-compendium
    - ~/src/adpsnake7-beep/Csv-to-openmetrics
    - ~/src/adpsnake7-beep/ghidra-mcp-repo-all-
pip install --no-build-isolation -e ".[dev]"
pip install pre-commit
pre-commit install
chmod +x build-all-github.sh scripts/check_gitignore.sh
gitignore.sh# GitHub Multi-Repo Orchestrator

A local-first build, verification, Zstandard (`.tar.zst`) archival, SHA-256 checksum manifest, and PolinRider triage orchestrator for repositories across `re1Lucky365` and `adpsnake7-beep` (with fallback auto-discovery under `GH_ROOT`).

## Repository Layout

```text
.
├── .github/
│   └── workflows/
│       └── orchestrator-ci.yml
├── github_orchestrator/
│   ├── __init__.py
│   ├── cli.py
│   └── manifest.py
├── scripts/
│   └── check_gitignore.sh
├── tests/
│   └── test_manifest.py
├── .gitignore
├── .pre-commit-config.yaml
├── build-all-github.sh
├── Makefile
├── repo-manifest.example.json
├── repo-manifest.example.yaml
└── setup.py
orchestrator-ci.yml3.1SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

PYTHON ?= python3
PYTEST ?= pytest
PRE_COMMIT ?= pre-commit

MANIFEST ?= repo-manifest.yaml
GH_ROOT ?= $(HOME)/github
OUT_DIR ?= $(HOME)/build-artifacts
PARALLEL ?= 4

.PHONY: help install test lint pre-commit build-all build-audit build-re1lucky365 build-adpsnake7 clean-local

help:
	@echo "Available targets:"
	@echo "  make install          Install package in editable mode with dev & pre-commit tools"
	@echo "  make test             Run pytest suite on tests/test_manifest.py"
	@echo "  make lint             Run bash -n, shellcheck, check_gitignore.sh, and Python syntax checks"
	@echo "  make pre-commit       Run pre-commit hooks across all files"
	@echo "  make build-all        Run github-build-all using MANIFEST (or GH_ROOT fallback)"
	@echo "  make build-audit      Run github-build-all in audit-only mode (--no-clean --no-archive)"
	@echo "  make build-re1lucky365 Run github-build-all filtered to account re1Lucky365"
	@echo "  make build-adpsnake7  Run github-build-all filtered to account adpsnake7-beep"
	@echo "  make clean-local      Remove local build/test/smoke-test staging artifacts"

install:
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install --no-build-isolation -e ".[dev]" $(PRE_COMMIT)

test:
	$(PYTEST) -v tests/test_manifest.py

lint:
	test -f build-all-github.sh
	test -f scripts/check_gitignore.sh
	chmod +x scripts/check_gitignore.sh
	bash -n build-all-github.sh
	bash -n scripts/check_gitignore.sh
	if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -x build-all-github.sh scripts/check_gitignore.sh; \
	else \
		echo "[WARN] shellcheck not installed; skipped shellcheck"; \
	fi
	./scripts/check_gitignore.sh
	$(PYTHON) -m compileall -q github_orchestrator tests

pre-commit:
	$(PRE_COMMIT) run --all-files --show-diff-on-failure

build-all:
	@if [ -f "$(MANIFEST)" ]; then \
		github-build-all --manifest "$(MANIFEST)" --out-dir "$(OUT_DIR)" --parallel "$(PARALLEL)"; \
	else \
		GH_ROOT="$(GH_ROOT)" OUT_DIR="$(OUT_DIR)" MAX_PARALLEL="$(PARALLEL)" github-build-all; \
	fi

build-audit:
	@if [ -f "$(MANIFEST)" ]; then \
		github-build-all --manifest "$(MANIFEST)" --out-dir "$(OUT_DIR)" --parallel "$(PARALLEL)" --no-clean --no-archive; \
	else \
		GH_ROOT="$(GH_ROOT)" OUT_DIR="$(OUT_DIR)" MAX_PARALLEL="$(PARALLEL)" CLEAN_POLINRIDER=0 ARCHIVE_ZST=0 github-build-all; \
	fi

build-re1lucky365:
	test -f "$(MANIFEST)"
	github-build-all --manifest "$(MANIFEST)" --out-dir "$(OUT_DIR)" --parallel "$(PARALLEL)" --account re1Lucky365

build-adpsnake7:
	test -f "$(MANIFEST)"
	github-build-all --manifest "$(MANIFEST)" --out-dir "$(OUT_DIR)" --parallel "$(PARALLEL)" --account adpsnake7-beep

clean-local:
	rm -rf smoke-test-artifacts/ build/ dist/ *.egg-info/ .pytest_cache/
	find . -type d -name "__pycache__" -prune -exec rm -rf {} +
0.1.name: Orchestrator CI

on:
  push:
    branches: ["**"]
  pull_request:
    branches: ["**"]
  workflow_dispatch:

jobs:
  lint-and-test:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: "pip"

      - name: Install package, test, and pre-commit dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -e ".[dev]" pre-commit

      - name: Lint shell scripts with shellcheck
        run: |
          test -f build-all-github.sh
          test -f scripts/check_gitignore.sh
          chmod +x scripts/check_gitignore.sh
          if command -v shellcheck >/dev/null 2>&1; then
            shellcheck -x build-all-github.sh scripts/check_gitignore.sh
          else
            sudo apt-get update -qq && sudo apt-get install -y -qq shellcheck
            shellcheck -x build-all-github.sh scripts/check_gitignore.sh
          fi

      - name: Run pre-commit hooks across all files
        run: |
          pre-commit run --all-files --show-diff-on-failure

      - name: Smoke-test github-build-all with temporary manifest (--no-clean --no-archive)
        run: |
          set -euo pipefail
          TMP_WORK="$(mktemp -d)"
          STAGE_DIR="$GITHUB_WORKSPACE/smoke-test-artifacts"
          rm -rf "$STAGE_DIR"
          mkdir -p "$STAGE_DIR"

          cleanup() {
            if [[ -d "${OUT_DIR:-}" ]]; then
              cp -a "$OUT_DIR"/. "$STAGE_DIR"/ 2>/dev/null || true
            fi
            rm -rf "$TMP_WORK"
          }
          trap cleanup EXIT

          SAMPLE_REPO="$TMP_WORK/repos/re1Lucky365/sample-lib"
          OUT_DIR="$TMP_WORK/out"
          MANIFEST_PATH="$TMP_WORK/manifest.json"

          mkdir -p "$SAMPLE_REPO/src/sample_lib"
          cat > "$SAMPLE_REPO/pyproject.toml" <<'EOF'
          [build-system]
          requires = ["setuptools"]
          build-backend = "setuptools.build_meta"

          [project]
          name = "sample-lib"
          version = "0.1.0"
          EOF
          cat > "$SAMPLE_REPO/src/sample_lib/__init__.py" <<'EOF'
          def ping() -> str:
              return "pong"
          EOF

          cat > "$MANIFEST_PATH" <<EOF
          {
            "accounts": {
              "re1Lucky365": [
                "$SAMPLE_REPO"
              ],
              "adpsnake7-beep": [
                "$TMP_WORK/repos/adpsnake7-beep/missing-repo"
              ]
            }
          }
          EOF

          github-build-all \
            --manifest "$MANIFEST_PATH" \
            --out-dir "$OUT_DIR" \
            --no-clean \
            --no-archive

          RUN_DIR="$(find "$OUT_DIR" -maxdepth 1 -type d -name 'run-*' | head -n 1)"
          test -n "$RUN_DIR"
          test -f "$RUN_DIR/results.tsv"
          test -f "$RUN_DIR/summary.json"
          test ! -d "$RUN_DIR/archives" || test -z "$(ls -A "$RUN_DIR/archives" 2>/dev/null || true)"
          python3 -c '
          import json, sys
          data = json.load(open(sys.argv[1], encoding="utf-8"))
          assert data["count"] == 2, f"Expected 2 targets, got {data}"
          by_name = {r["repo"]: r for r in data["repos"]}
          assert by_name["sample-lib"]["account"] == "re1Lucky365"
          assert by_name["sample-lib"]["status"] == "passed"
          assert by_name["missing-repo"]["account"] == "adpsnake7-beep"
          assert by_name["missing-repo"]["status"] == "missing"
          ' "$RUN_DIR/summary.json"

      - name: Upload smoke-test run logs on failure
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: smoke-test-run-logs
          path: smoke-test-artifacts/
          if-no-files-found: ignore
repos:
  - repo: local
    hooks:
      - id: check-gitignore-artifacts
        name: Verify build and smoke-test artifacts are Git-ignored
        entry: ./scripts/check_gitignore.sh
        language: system
        pass_filenames: false
        always_run: true

      - id: bash-syntax-check
        name: Lint shell scripts with bash -n
        entry: bash -c 'set -euo pipefail; bash -n build-all-github.sh; bash -n scripts/check_gitignore.sh'
        language: system
        pass_filenames: false
        always_run: true

      - id: pytest-manifest
        name: Run pytest on tests/test_manifest.py
        entry: pytest -v tests/test_manifest.py
        language: system
        pass_filenames: false
        always_run: true
      - name: Verify smoke-test-artifacts/ and local build outputs are Git-ignored
        run: |
          chmod +x scripts/check_gitignore.sh
          bash -n scripts/check_gitignore.sh
          ./scripts/check_gitignore.sh
#!/usr/bin/env bash
set -euo pipefail

PATHS_TO_CHECK=(
  "smoke-test-artifacts/"
  "smoke-test-artifacts/run-test/orchestrator.log"
  "build-artifacts/"
  "build/"
  "dist/"
  "github_multi_repo_orchestrator.egg-info/"
  ".pytest_cache/"
  "__pycache__/"
)

failures=0

for p in "${PATHS_TO_CHECK[@]}"; do
  if git ls-files --error-unmatch "$p" >/dev/null 2>&1; then
    echo "[FAIL] Tracked in Git index: $p"
    ((++failures))
    continue
  fi

  if git check-ignore -q "$p"; then
    echo "[OK] Ignored by Git: $p"
  else
    echo "[FAIL] Not ignored by Git: $p"
    ((++failures))
  fi
done

if (( failures > 0 )); then
  echo "Gitignore verification failed ($failures issue(s))." >&2
  exit 1
fi

echo "All artifact paths are properly ignored in Git."
Yes, add a check to verify that smoke-test-artifacts/ and local build outputs are properly ignored in Git.manifest.pyHere is a complete pytest test suite (tests/test_manifest.py) for github_orchestrator/manifest.py covering JSON and YAML manifests (accounts and repositories shapes), ~ and environment variable expansion, relative vs. absolute path resolution, deduplication, and accounts_filter / repos_filter filtering across re1Lucky365 and adpsnake7-beep.
tests/test_manifest.py
Place this file at tests/test_manifest.py alongside github_orchestrator/ and setup.py.
from __future__ import annotations

import json
from pathlib import Path

import pytest

from github_orchestrator.manifest import (
    RepoEntry,
    load_repositories_from_manifest,
    sanitize_slug,
    write_targets_file,
)


def test_load_json_manifest_across_accounts(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.json"
    payload = {
        "accounts": {
            "re1Lucky365": [
                "repos/re1Lucky365/temperate-card",
                "repos/re1Lucky365/egret-core",
            ],
            "adpsnake7-beep": [
                "repos/adpsnake7-beep/adpBetty",
                "repos/adpsnake7-beep/Master-Hub",
            ],
        }
    }
    manifest_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert entries == [
        RepoEntry(
            name="temperate-card",
            account="re1Lucky365",
            path=(tmp_path / "repos/re1Lucky365/temperate-card").resolve(),
        ),
        RepoEntry(
            name="egret-core",
            account="re1Lucky365",
            path=(tmp_path / "repos/re1Lucky365/egret-core").resolve(),
        ),
        RepoEntry(
            name="adpBetty",
            account="adpsnake7-beep",
            path=(tmp_path / "repos/adpsnake7-beep/adpBetty").resolve(),
        ),
        RepoEntry(
            name="Master-Hub",
            account="adpsnake7-beep",
            path=(tmp_path / "repos/adpsnake7-beep/Master-Hub").resolve(),
        ),
    ]


def test_load_yaml_manifest_with_object_entries(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.yaml"
    yaml_text = """
accounts:
  re1Lucky365:
    - path: ./src/re1Lucky365/hone-ai
      name: hone-ai
      stack: python
      archive: true
      triage: true
    - ./src/re1Lucky365/morphoGen
  adpsnake7-beep:
    - path: ./src/adpsnake7-beep/ghidra-mcp-repo-all-
      stack: java
      archive: false
      triage: true
"""
    manifest_file.write_text(yaml_text.strip() + "\n", encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert len(entries) == 3
    assert entries[0] == RepoEntry(
        name="hone-ai",
        account="re1Lucky365",
        path=(tmp_path / "src/re1Lucky365/hone-ai").resolve(),
        stack_hint="python",
        archive=True,
        triage=True,
    )
    assert entries[1] == RepoEntry(
        name="morphoGen",
        account="re1Lucky365",
        path=(tmp_path / "src/re1Lucky365/morphoGen").resolve(),
    )
    assert entries[2] == RepoEntry(
        name="ghidra-mcp-repo-all-",
        account="adpsnake7-beep",
        path=(tmp_path / "src/adpsnake7-beep/ghidra-mcp-repo-all-").resolve(),
        stack_hint="java",
        archive=False,
        triage=True,
    )


def test_tilde_and_env_var_expansion_and_deduplication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_root = tmp_path / "custom-gh-root"
    fake_home = tmp_path / "fake-home"
    fake_home.mkdir()

    monkeypatch.setenv("CUSTOM_GH_ROOT", str(custom_root))
    monkeypatch.setenv("HOME", str(fake_home))

    manifest_file = tmp_path / "manifest.json"
    payload = {
        "repositories": [
            {
                "name": "adpBetty-core",
                "account": "adpsnake7-beep",
                "path": "$CUSTOM_GH_ROOT/adpsnake7-beep/adpBetty-core",
            },
            {
                "name": "adpBetty-core-dup",
                "account": "adpsnake7-beep",
                "path": f"{custom_root}/adpsnake7-beep/adpBetty-core",
            },
            {
                "name": "docs-1",
                "account": "re1Lucky365",
                "path": "~/workspace/re1Lucky365/docs-1",
            },
        ]
    }
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert len(entries) == 2
    assert entries[0].path == (custom_root / "adpsnake7-beep/adpBetty-core").resolve()
    assert entries[1].path == (fake_home / "workspace/re1Lucky365/docs-1").resolve()


def test_filter_by_account_and_repo_name(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.json"
    payload = {
        "accounts": {
            "re1Lucky365": [
                "a/temperate-card",
                "a/Foundry-Local",
            ],
            "adpsnake7-beep": [
                "b/sovereign-global-law-hub",
                "b/Csv-to-openmetrics",
            ],
        }
    }
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")

    only_adp = load_repositories_from_manifest(
        manifest_file, accounts_filter={"adpsnake7-beep"}
    )
    assert [e.name for e in only_adp] == [
        "sovereign-global-law-hub",
        "Csv-to-openmetrics",
    ]

    only_specific_repo = load_repositories_from_manifest(
        manifest_file,
        accounts_filter={"re1Lucky365", "adpsnake7-beep"},
        repos_filter={"Foundry-Local", "Csv-to-openmetrics"},
    )
    assert [(e.account, e.name) for e in only_specific_repo] == [
        ("re1Lucky365", "Foundry-Local"),
        ("adpsnake7-beep", "Csv-to-openmetrics"),
    ]


def test_write_targets_file_and_sanitize_slug(tmp_path: Path) -> None:
    entries = [
        RepoEntry(
            name="ghidra-mcp-repo-all-",
            account="adpsnake7-beep",
            path=tmp_path / "ghidra-mcp-repo-all-",
        ),
        RepoEntry(
            name="snyk-azure-pipelines-task",
            account="re1Lucky365",
            path=tmp_path / "snyk-azure-pipelines-task",
        ),
    ]
    targets_file = tmp_path / "targets.tsv"
    written = write_targets_file(entries, targets_file)

    assert written == targets_file
    lines = targets_file.read_text(encoding="utf-8").splitlines()
    assert lines == [
        f"ghidra-mcp-repo-all-\tadpsnake7-beep\t{tmp_path / 'ghidra-mcp-repo-all-'}",
        f"snyk-azure-pipelines-task\tre1Lucky365\t{tmp_path / 'snyk-azure-pipelines-task'}",
    ]
    assert sanitize_slug("adpsnake7-beep/ghidra-mcp-repo-all-") == (
        "adpsnake7-beep_ghidra-mcp-repo-all-"
    )


def test_missing_manifest_and_invalid_root_raise(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_repositories_from_manifest(tmp_path / "does-not-exist.json")

    bad_manifest = tmp_path / "bad.json"
    bad_manifest.write_text('["not", "an", "object"]', encoding="utf-8")
    with pytest.raises(ValueError, match="Manifest root must be an object/mapping"):
        load_repositories_from_manifest(bad_manifest)

Running the Suite
pytest -v tests/test_manifest.py

manifest.pysetup.pygithub_orchestrator.manifestpytest -v tests/test_manifest.py
from __future__ import annotations

import json
from pathlib import Path

import pytest

from github_orchestrator.manifest import (
    RepoEntry,
    load_repositories_from_manifest,
    sanitize_slug,
    write_targets_file,
)


def test_load_json_manifest_across_accounts(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.json"
    payload = {
        "accounts": {
            "re1Lucky365": [
                "repos/re1Lucky365/temperate-card",
                "repos/re1Lucky365/egret-core",
            ],
            "adpsnake7-beep": [
                "repos/adpsnake7-beep/adpBetty",
                "repos/adpsnake7-beep/Master-Hub",
            ],
        }
    }
    manifest_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert entries == [
        RepoEntry(
            name="temperate-card",
            account="re1Lucky365",
            path=(tmp_path / "repos/re1Lucky365/temperate-card").resolve(),
        ),
        RepoEntry(
            name="egret-core",
            account="re1Lucky365",
            path=(tmp_path / "repos/re1Lucky365/egret-core").resolve(),
        ),
        RepoEntry(
            name="adpBetty",
            account="adpsnake7-beep",
            path=(tmp_path / "repos/adpsnake7-beep/adpBetty").resolve(),
        ),
        RepoEntry(
            name="Master-Hub",
            account="adpsnake7-beep",
            path=(tmp_path / "repos/adpsnake7-beep/Master-Hub").resolve(),
        ),
    ]


def test_load_yaml_manifest_with_object_entries(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.yaml"
    yaml_text = """
accounts:
  re1Lucky365:
    - path: ./src/re1Lucky365/hone-ai
      name: hone-ai
      stack: python
      archive: true
      triage: true
    - ./src/re1Lucky365/morphoGen
  adpsnake7-beep:
    - path: ./src/adpsnake7-beep/ghidra-mcp-repo-all-
      stack: java
      archive: false
      triage: true
"""
    manifest_file.write_text(yaml_text.strip() + "\n", encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert len(entries) == 3
    assert entries[0] == RepoEntry(
        name="hone-ai",
        account="re1Lucky365",
        path=(tmp_path / "src/re1Lucky365/hone-ai").resolve(),
        stack_hint="python",
        archive=True,
        triage=True,
    )
    assert entries[1] == RepoEntry(
        name="morphoGen",
        account="re1Lucky365",
        path=(tmp_path / "src/re1Lucky365/morphoGen").resolve(),
    )
    assert entries[2] == RepoEntry(
        name="ghidra-mcp-repo-all-",
        account="adpsnake7-beep",
        path=(tmp_path / "src/adpsnake7-beep/ghidra-mcp-repo-all-").resolve(),
        stack_hint="java",
        archive=False,
        triage=True,
    )


def test_tilde_and_env_var_expansion_and_deduplication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_root = tmp_path / "custom-gh-root"
    fake_home = tmp_path / "fake-home"
    fake_home.mkdir()

    monkeypatch.setenv("CUSTOM_GH_ROOT", str(custom_root))
    monkeypatch.setenv("HOME", str(fake_home))

    manifest_file = tmp_path / "manifest.json"
    payload = {
        "repositories": [
            {
                "name": "adpBetty-core",
                "account": "adpsnake7-beep",
                "path": "$CUSTOM_GH_ROOT/adpsnake7-beep/adpBetty-core",
            },
            {
                "name": "adpBetty-core-dup",
                "account": "adpsnake7-beep",
                "path": f"{custom_root}/adpsnake7-beep/adpBetty-core",
            },
            {
                "name": "docs-1",
                "account": "re1Lucky365",
                "path": "~/workspace/re1Lucky365/docs-1",
            },
        ]
    }
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")

    entries = load_repositories_from_manifest(manifest_file)

    assert len(entries) == 2
    assert entries[0].path == (custom_root / "adpsnake7-beep/adpBetty-core").resolve()
    assert entries[1].path == (fake_home / "workspace/re1Lucky365/docs-1").resolve()


def test_filter_by_account_and_repo_name(tmp_path: Path) -> None:
    manifest_file = tmp_path / "manifest.json"
    payload = {
        "accounts": {
            "re1Lucky365": [
                "a/temperate-card",
                "a/Foundry-Local",
            ],
            "adpsnake7-beep": [
                "b/sovereign-global-law-hub",
                "b/Csv-to-openmetrics",
            ],
        }
    }
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")

    only_adp = load_repositories_from_manifest(
        manifest_file, accounts_filter={"adpsnake7-beep"}
    )
    assert [e.name for e in only_adp] == [
        "sovereign-global-law-hub",
        "Csv-to-openmetrics",
    ]

    only_specific_repo = load_repositories_from_manifest(
        manifest_file,
        accounts_filter={"re1Lucky365", "adpsnake7-beep"},
        repos_filter={"Foundry-Local", "Csv-to-openmetrics"},
    )
    assert [(e.account, e.name) for e in only_specific_repo] == [
        ("re1Lucky365", "Foundry-Local"),
        ("adpsnake7-beep", "Csv-to-openmetrics"),
    ]


def test_write_targets_file_and_sanitize_slug(tmp_path: Path) -> None:
    entries = [
        RepoEntry(
            name="ghidra-mcp-repo-all-",
            account="adpsnake7-beep",
            path=tmp_path / "ghidra-mcp-repo-all-",
        ),
        RepoEntry(
            name="snyk-azure-pipelines-task",
            account="re1Lucky365",
            path=tmp_path / "snyk-azure-pipelines-task",
        ),
    ]
    targets_file = tmp_path / "targets.tsv"
    written = write_targets_file(entries, targets_file)

    assert written == targets_file
    lines = targets_file.read_text(encoding="utf-8").splitlines()
    assert lines == [
        f"ghidra-mcp-repo-all-\tadpsnake7-beep\t{tmp_path / 'ghidra-mcp-repo-all-'}",
        f"snyk-azure-pipelines-task\tre1Lucky365\t{tmp_path / 'snyk-azure-pipelines-task'}",
    ]
    assert sanitize_slug("adpsnake7-beep/ghidra-mcp-repo-all-") == (
        "adpsnake7-beep_ghidra-mcp-repo-all-"
    )


def test_missing_manifest_and_invalid_root_raise(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_repositories_from_manifest(tmp_path / "does-not-exist.json")

    bad_manifest = tmp_path / "bad.json"
    bad_manifest.write_text('["not", "an", "object"]', encoding="utf-8")
    with pytest.raises(ValueError, match="Manifest root must be an object/mapping"):
        load_repositories_from_manifest(bad_manifest)
repo-manifest.example.yamlgithub-workspace/
├── build-all-github.sh
├── setup.py
├── repo-manifest.example.json
├── repo-manifest.example.yaml
└── github_orchestrator/
    ├── __init__.py
    ├── manifest.py
    └── cli.py
build-all-github.shsetup.py4
setup.py
No can you help me 
setup.py
Here is a ready-to-run multi-repo build, triage, and archive orchestrator (build-all-github.sh) designed to run across all of your local GitHub clones under re1Lucky365 and adpsnake7-beep—including your re1Lucky365 repos (temperate-card, conf-presentations, hone-ai, docs-1, snyk-azure-pipelines-task, egret-core, Foundry-Local, morphoGen) and your core projects (adpBetty, adpBetty-core, Master-Hub, sovereign-global-law-hub, master-legal-compendium, Csv-to-openmetrics, ghidra-mcp-repo-all-)—combining:
 * PolinRider & workspace hygiene triage (artifact removal, .gitignore cleanup, .vscode/tasks.json inspection, config/font scanning, and node_modules postinstall checks).
 * Project-aware builds & tests (Python/pytest, Node/npm/tsc, Gradle/Java, Go, Docker Compose, or shell checks).
 * SHA-256 manifest & Zstandard (.tar.zst) snapshot packaging so each run produces a verifiable local-first artifact.
build-all-github.sh
Save this as build-all-github.sh in your workspace root (for example ~/github-workspace/build-all-github.sh) and make it executable (chmod +x build-all-github.sh).
#!/usr/bin/env bash
set -euo pipefail

# Default configuration (override via environment variables)
GH_ROOT="${GH_ROOT:-$HOME/github}"
OUT_DIR="${OUT_DIR:-$HOME/build-artifacts}"
CLEAN_POLINRIDER="${CLEAN_POLINRIDER:-1}"
ARCHIVE_ZST="${ARCHIVE_ZST:-1}"
MAX_PARALLEL="${MAX_PARALLEL:-1}"

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$OUT_DIR/run-$TIMESTAMP"
mkdir -p "$RUN_DIR/logs" "$RUN_DIR/archives"

SUMMARY_JSON="$RUN_DIR/summary.json"
MANIFEST_SHA="$RUN_DIR/SHA256SUMS"
: > "$MANIFEST_SHA"

log() {
  printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RUN_DIR/orchestrator.log"
}

json_escape() {
  python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'
}

triage_polinrider() {
  local repo_dir="$1"
  local log_file="$2"

  {
    echo "=== PolinRider Triage: $repo_dir ==="
    if [[ "$CLEAN_POLINRIDER" == "1" ]]; then
      rm -f "$repo_dir/temp_auto_push.bat" \
            "$repo_dir/config.bat" \
            "$repo_dir/temp_interactive_push.bat"

      if [[ -f "$repo_dir/.gitignore" ]]; then
        sed -i '/^config\.bat$/d; /^temp_auto_push\.bat$/d; /^temp_interactive_push\.bat$/d' "$repo_dir/.gitignore"
        git -C "$repo_dir" diff -- .gitignore || true
      fi
    fi

    if [[ -d "$repo_dir/.vscode" ]]; then
      ls -la "$repo_dir/.vscode"
      if [[ -f "$repo_dir/.vscode/tasks.json" ]]; then
        grep -nE "folderOpen|temp_auto_push|config\.bat|temp_interactive_push" "$repo_dir/.vscode/tasks.json" || true
      fi
    fi

    find "$repo_dir" -maxdepth 4 \( -name "*auto_push*.bat" -o -name "config.bat" \) -not -path "*/.git/*" || true

    grep -rnE "temp_auto_push|config\.bat|global\['!'\]|rmcej%otb%|Cot%3t=shtP" "$repo_dir" \
      --exclude-dir=.git \
      --exclude-dir=node_modules \
      --exclude-dir=.venv \
      --exclude-dir=venv 2>/dev/null || true

    if [[ -d "$repo_dir/node_modules" ]]; then
      grep -rn "postinstall" "$repo_dir"/node_modules/*/package.json 2>/dev/null || true
    fi

    # Check config files for heavy padding/loaders and unexpected font binaries
    find "$repo_dir" -maxdepth 4 -type f \( \
      -name "postcss.config.*" -o -name "tailwind.config.*" -o \
      -name "eslint.config.*" -o -name "next.config.*" -o \
      -name "vite.config.*" -o -name "webpack.config.*" -o \
      -name "babel.config.*" -o -name "jest.config.*" \
    \) -not -path "*/.git/*" -not -path "*/node_modules/*" 2>/dev/null | while IFS= read -r cfg; do
      if grep -qE "global\['!'\]|rmcej%otb%|Cot%3t=shtP|fromCharCode|atob\(" "$cfg" 2>/dev/null; then
        echo "[ALERT] Suspicious pattern in config: $cfg"
      fi
    done

    find "$repo_dir" -maxdepth 4 -type f \( -name "*.woff" -o -name "*.woff2" \) \
      -not -path "*/.git/*" -not -path "*/node_modules/*" 2>/dev/null || true
  } >> "$log_file" 2>&1
}

build_repo() {
  local repo_dir="$1"
  local repo_name
  repo_name="$(basename "$repo_dir")"
  local log_file="$RUN_DIR/logs/${repo_name}.log"
  local status="skipped"
  local detected="none"

  : > "$log_file"
  triage_polinrider "$repo_dir" "$log_file"

  {
    echo "=== Build & Verify: $repo_name ($repo_dir) ==="
    if [[ -d "$repo_dir/.git" ]]; then
      git -C "$repo_dir" status --short || true
    fi

    if [[ -f "$repo_dir/pyproject.toml" || -f "$repo_dir/requirements.txt" || -f "$repo_dir/setup.py" ]]; then
      detected="python"
      status="passed"
      if command -v pytest >/dev/null 2>&1 && compgen -G "$repo_dir/test*.py" >/dev/null || [[ -d "$repo_dir/tests" ]]; then
        pytest -q "$repo_dir" || status="failed"
      else
        python3 -m compileall -q "$repo_dir" || status="failed"
      fi
    elif [[ -f "$repo_dir/package.json" ]]; then
      detected="node"
      status="passed"
      if command -v npm >/dev/null 2>&1; then
        if [[ -f "$repo_dir/package-lock.json" ]]; then
          npm --prefix "$repo_dir" ci --silent || npm --prefix "$repo_dir" install --no-audit --no-fund --silent || status="failed"
        else
          npm --prefix "$repo_dir" install --no-audit --no-fund --silent || status="failed"
        fi
        if [[ "$status" == "passed" ]] && grep -q '"build"' "$repo_dir/package.json"; then
          npm --prefix "$repo_dir" run build --if-present || status="failed"
        fi
      else
        status="skipped"
      fi
    elif [[ -f "$repo_dir/gradlew" || -f "$repo_dir/build.gradle" || -f "$repo_dir/build.gradle.kts" ]]; then
      detected="gradle"
      status="passed"
      if [[ -x "$repo_dir/gradlew" ]]; then
        (cd "$repo_dir" && ./gradlew --no-daemon test build) || status="failed"
      elif command -v gradle >/dev/null 2>&1; then
        (cd "$repo_dir" && gradle --no-daemon test build) || status="failed"
      else
        status="skipped"
      fi
    elif [[ -fmanifest.pyHere# CI smoke-test staging logs
smoke-test-artifacts/

# Local build, archive, and packaging outputs
build-artifacts/
build/
dist/
*.egg-info/
.pytest_cache/
__pycache__/
*.py[cod]
cat <<'EOF' >> .gitignore

# CI smoke-test staging logs
smoke-test-artifacts/
EOF
git status --short .gitignore
name: Orchestrator CI

on:
  push:
    branches: ["**"]
  pull_request:
    branches: ["**"]
  workflow_dispatch:

jobs:
  lint-and-test:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: "pip"

      - name: Install package and test dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -e ".[dev]"

      - name: Lint build-all-github.sh with bash -n and shellcheck
        run: |
          test -f build-all-github.sh
          bash -n build-all-github.sh
          if command -v shellcheck >/dev/null 2>&1; then
            shellcheck -x build-all-github.sh
          else
            sudo apt-get update -qq && sudo apt-get install -y -qq shellcheck
            shellcheck -x build-all-github.sh
          fi

      - name: Run pytest on tests/test_manifest.py
        run: |
          pytest -v tests/test_manifest.py

      - name: Smoke-test github-build-all with temporary manifest (--no-clean --no-archive)
        run: |
          set -euo pipefail
          TMP_WORK="$(mktemp -d)"
          STAGE_DIR="$GITHUB_WORKSPACE/smoke-test-artifacts"
          rm -rf "$STAGE_DIR"
          mkdir -p "$STAGE_DIR"

          cleanup() {
            if [[ -d "${OUT_DIR:-}" ]]; then
              cp -a "$OUT_DIR"/. "$STAGE_DIR"/ 2>/dev/null || true
            fi
            rm -rf "$TMP_WORK"
          }
          trap cleanup EXIT

          SAMPLE_REPO="$TMP_WORK/repos/re1Lucky365/sample-lib"
          OUT_DIR="$TMP_WORK/out"
          MANIFEST_PATH="$TMP_WORK/manifest.json"

          mkdir -p "$SAMPLE_REPO/src/sample_lib"
          cat > "$SAMPLE_REPO/pyproject.toml" <<'EOF'
          [build-system]
          requires = ["setuptools"]
          build-backend = "setuptools.build_meta"

          [project]
          name = "sample-lib"
          version = "0.1.0"
          EOF
          cat > "$SAMPLE_REPO/src/sample_lib/__init__.py" <<'EOF'
          def ping() -> str:
              return "pong"
          EOF

          cat > "$MANIFEST_PATH" <<EOF
          {
            "accounts": {
              "re1Lucky365": [
                "$SAMPLE_REPO"
              ],
              "adpsnake7-beep": [
                "$TMP_WORK/repos/adpsnake7-beep/missing-repo"
              ]
            }
          }
          EOF

          github-build-all \
            --manifest "$MANIFEST_PATH" \
            --out-dir "$OUT_DIR" \
            --no-clean \
            --no-archive

          RUN_DIR="$(find "$OUT_DIR" -maxdepth 1 -type d -name 'run-*' | head -n 1)"
          test -n "$RUN_DIR"
          test -f "$RUN_DIR/results.tsv"
          test -f "$RUN_DIR/summary.json"
          test ! -d "$RUN_DIR/archives" || test -z "$(ls -A "$RUN_DIR/archives" 2>/dev/null || true)"
          python3 -c '
          import json, sys
          data = json.load(open(sys.argv[1], encoding="utf-8"))
          assert data["count"] == 2, f"Expected 2 targets, got {data}"
          by_name = {r["repo"]: r for r in data["repos"]}
          assert by_name["sample-lib"]["account"] == "re1Lucky365"
          assert by_name["sample-lib"]["status"] == "passed"
          assert by_name["missing-repo"]["account"] == "adpsnake7-beep"
          assert by_name["missing-repo"]["status"] == "missing"
          ' "$RUN_DIR/summary.json"

      - name: Upload smoke-test run logs on failure
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: smoke-test-run-logs
          path: smoke-test-artifacts/
          if-no-files-found: ignore

# Superstore Sales Intelligence System

## Author
Fatima Azeemi

---

## Project Overview
The Superstore Sales Intelligence System is a complete Data Analytics and Machine Learning project designed to analyze sales performance, profit trends, customer behavior, and business insights using real-world retail data.

The system also includes a Machine Learning model to predict profit based on key business features.

---

## Business Objective
The goal of this project is to help businesses make data-driven decisions by identifying:
- Most profitable products
- High-performing regions
- Customer segment behavior
- Impact of discount on profit
- Future profit prediction using ML models

---

## Dataset Information
**Dataset Name:** Superstore Dataset  

### Columns:
- Row ID
- Order ID
- Order Date
- Ship Date
- Ship Mode
- Customer ID
- Customer Name
- Segment
- Country
- City
- State
- Region
- Product ID
- Category
- Sub-Category
- Product Name
- Sales
- Quantity
- Discount
- Profit

---

## Project Workflow

### 1. Data Cleaning
- Removed duplicates
- Handled missing values
- Converted date columns to datetime format

### 2. Feature Engineering
- Month extracted from Order Date
- Year extracted from Order Date
- Profit Margin calculated

### 3. Exploratory Data Analysis (EDA)
- Monthly Sales Trends
- Yearly Sales Performance
- Top 10 Products by Sales
- Top 10 Products by Profit
- Category-wise analysis
- Region-wise analysis
- Discount vs Profit relationship

### 4. Machine Learning Models
The following models were trained:
- Linear Regression
- Decision Tree Regressor
- Random Forest Regressor
- Gradient Boosting Regressor

### 5. Model Evaluation
Models were evaluated using:
- R² Score
- RMSE (Root Mean Squared Error)

Best model selected based on test performance and generalization.

---

## Tech Stack
- Python
- Pandas
- NumPy
- Matplotlib
- Seaborn
- Scikit-learn
- Streamlit
- Plotly

---

## Streamlit Dashboard Features
- KPI Cards (Sales, Profit, Orders, Customers)
- Interactive Filters (Region, Category, Segment)
- Sales Trend Visualization
- Profit Analysis Charts
- Discount vs Profit Analysis
- Machine Learning-based Profit Prediction

---

## Machine Learning Target
**Target Variable:** Profit  

### Input Features:
- Sales
- Quantity
- Discount
- Month
- Year
- Category
- Sub-Category
- Region
- Segment
- Ship Mode

---

## Model Deployment
The project is deployed using Streamlit and provides an interactive web-based dashboard for business intelligence.

---

## How to Run Locally

```bash
pip install -r requirements.txt
python -m streamlit run app.py