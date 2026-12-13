#!/usr/bin/env python3
#
# tests/test_backup_schema_only.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Tests for the schema-and-data (format v2) backup archive.

These tests exercise the pure functions in ``app.api.backup`` without booting
the FastAPI app: schema export, data export, archive creation, tar validation,
manifest handling, TSDB range filtering and the configuration restore.
"""

from __future__ import annotations

import gzip
import io
import json
import sqlite3
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.api import backup

SECRET_KEY = "test-secret-key-0123456789"


def _make_db(
	path: Path,
	*,
	username: str = "admin",
	setting_value: str = "do-not-export-via-schema",
) -> None:
	conn = sqlite3.connect(str(path))
	try:
		conn.executescript(f"""
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
            CREATE UNIQUE INDEX idx_users_username ON users(username);
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
            CREATE VIEW user_count AS SELECT COUNT(*) AS n FROM users;
            INSERT INTO users (username) VALUES ({username!r});
            INSERT INTO settings (key, value) VALUES ('secret', {setting_value!r});
            """)
		conn.commit()
	finally:
		conn.close()


def _open_members(archive: Path) -> dict[str, bytes]:
	out: dict[str, bytes] = {}
	with tarfile.open(archive, mode="r:gz") as tar:
		for member in tar.getmembers():
			if member.isfile():
				stream = tar.extractfile(member)
				assert stream is not None
				out[member.name] = stream.read()
	return out


def _opts(include_tsdb: bool = False, rng: str = "30d") -> backup.BackupCreateOptions:
	return backup.BackupCreateOptions(include_tsdb_metrics=include_tsdb, tsdb_range=rng)


def test_backup_download_range_override_is_independent_of_saved_settings(tmp_path: Path) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)
	conn = sqlite3.connect(str(db))
	try:
		conn.execute(
			"INSERT INTO settings (key, value) VALUES (?, ?)",
			(backup.SETTING_BACKUP_INCLUDE_TSDB, "0"),
		)
		conn.execute(
			"INSERT INTO settings (key, value) VALUES (?, ?)",
			(backup.SETTING_BACKUP_TSDB_RANGE, "7d"),
		)
		conn.commit()

		options = backup._get_backup_create_options(conn, "90d")
		settings_only = backup._get_backup_create_options(conn, "none")
	finally:
		conn.close()

	assert options == backup.BackupCreateOptions(include_tsdb_metrics=True, tsdb_range="90d")
	assert settings_only == backup.BackupCreateOptions(include_tsdb_metrics=False, tsdb_range="30d")


def test_backup_download_range_override_rejects_invalid_value(tmp_path: Path) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)
	conn = sqlite3.connect(str(db))
	try:
		with pytest.raises(HTTPException, match="Invalid backup metrics range"):
			backup._get_backup_create_options(conn, "all")
	finally:
		conn.close()


# ─── Schema export ───────────────────────────────────────────────────────────


def test_schema_export_has_ddl_and_no_rows(tmp_path: Path) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)
	schema = backup._export_sqlite_schema(db)

	assert "CREATE TABLE users" in schema
	assert "CREATE UNIQUE INDEX idx_users_username" in schema
	assert "CREATE VIEW user_count" in schema
	# No row data must appear in the DDL export.
	assert "INSERT" not in schema.upper()
	assert "admin" not in schema
	assert "do-not-export-via-schema" not in schema
	assert "sqlite_" not in schema


# ─── Data export ─────────────────────────────────────────────────────────────


def test_data_export_includes_known_tables_and_rows(tmp_path: Path) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)
	data_sql = backup._export_sqlite_data(db)

	# The tables that exist in _make_db are users and settings.
	assert "INSERT INTO" in data_sql
	assert "admin" in data_sql
	assert "do-not-export-via-schema" in data_sql
	# Schema DDL must not appear in the data export.
	assert "CREATE TABLE" not in data_sql.upper()


def test_data_export_skips_missing_tables(tmp_path: Path) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)
	data_sql = backup._export_sqlite_data(db)
	# Tables from _BACKUP_DATA_TABLES that don't exist in _make_db schema
	# (e.g. interfaces, peers, nodes) must not appear.
	assert "interfaces" not in data_sql
	assert "peers" not in data_sql


# ─── Archive creation ─────────────────────────────────────────────────────────


def test_archive_without_tsdb_contains_manifest_schema_and_data(tmp_path: Path) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)
	archive, filename, size = backup._create_backup_archive(tmp_path, db, SECRET_KEY, _opts())

	try:
		members = _open_members(archive)
		assert set(members) == {"backup.json", "data/schema.sql", "data/data.sql"}
		manifest = json.loads(members["backup.json"])
		assert manifest["format_version"] == 2
		assert manifest["database"] == "schema_and_data"
		assert manifest["include_tsdb_metrics"] is False
		assert manifest["tsdb_range"] is None
		assert filename.startswith("wirebuddy_backup_") and filename.endswith(".tar.gz")
		assert size == archive.stat().st_size
		# data.sql must contain the INSERT for the admin user
		data_sql = members["data/data.sql"].decode()
		assert "admin" in data_sql
		assert "INSERT INTO" in data_sql
	finally:
		archive.unlink(missing_ok=True)


def test_archive_with_tsdb_filters_by_range(tmp_path: Path) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)

	tsdb = tmp_path / "tsdb" / "network"
	tsdb.mkdir(parents=True)
	now = datetime.now(UTC)
	recent = (now - timedelta(days=3)).isoformat()
	old = (now - timedelta(days=200)).isoformat()
	series = tsdb / "iface_eth0.jsonl"
	series.write_text(
		json.dumps({"ts": old, "value": {"total": 1}}) + "\n" + json.dumps({"ts": recent, "value": {"total": 2}}) + "\n",
		encoding="utf-8",
	)
	rotated = tsdb / "iface_eth0.jsonl.000001.gz"
	rotated.write_bytes(gzip.compress((json.dumps({"ts": old, "value": {"total": 0}}) + "\n").encode()))

	archive, _filename, _size = backup._create_backup_archive(tmp_path, db, SECRET_KEY, _opts(True, "30d"))
	try:
		members = _open_members(archive)
		assert "data/data.sql" in members
		assert "data/tsdb/network/iface_eth0.jsonl" in members
		assert "data/tsdb/network/iface_eth0.jsonl.000001.gz" not in members
		lines = members["data/tsdb/network/iface_eth0.jsonl"].decode().splitlines()
		assert len(lines) == 1
		assert json.loads(lines[0])["value"]["total"] == 2
	finally:
		archive.unlink(missing_ok=True)


# ─── Tar validation ───────────────────────────────────────────────────────────


def test_tar_validation_rejects_legacy_members(tmp_path: Path) -> None:
	legacy = tmp_path / "legacy.tar.gz"
	with tarfile.open(legacy, mode="w:gz") as tar:
		for name in ("data/wirebuddy.db", "data/certs/cert.pem", "data/dns/unbound.conf"):
			data = b"x"
			info = tarfile.TarInfo(name)
			info.size = len(data)
			tar.addfile(info, io.BytesIO(data))

	with tarfile.open(legacy, mode="r:gz") as tar:
		with pytest.raises(HTTPException) as exc:
			backup._validate_tar_members(tar)
	assert exc.value.status_code == 400


# ─── Schema SQL validation ────────────────────────────────────────────────────


def test_validate_schema_sql_accepts_and_rejects() -> None:
	backup._validate_schema_sql("CREATE TABLE t (id INTEGER PRIMARY KEY);")
	with pytest.raises(HTTPException):
		backup._validate_schema_sql("this is not valid sql;")
	with pytest.raises(HTTPException):
		backup._validate_schema_sql("   ")


def test_validate_schema_sql_rejects_row_data() -> None:
	with pytest.raises(HTTPException):
		backup._validate_schema_sql("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT);\nINSERT INTO users (username) VALUES ('admin');\n")
	for malicious in (
		"DROP TABLE users;",
		"ATTACH DATABASE 'x.db' AS x;",
		"PRAGMA journal_mode=WAL;",
		"DELETE FROM users;",
	):
		with pytest.raises(HTTPException):
			backup._validate_schema_sql(malicious)


def test_validate_schema_sql_accepts_trigger_with_dml_body() -> None:
	backup._validate_schema_sql(
		"CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER);\nCREATE TRIGGER bump AFTER INSERT ON t BEGIN\n  UPDATE t SET n = n + 1 WHERE id = NEW.id;\nEND;\n"
	)


# ─── Data SQL validation ──────────────────────────────────────────────────────


def test_validate_data_sql_accepts_inserts_and_empty() -> None:
	schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);"
	# Valid INSERT
	backup._validate_data_sql(schema, 'INSERT INTO "t" ("id", "v") VALUES (1, \'hello\');')
	# Empty data is valid (fresh install with no rows)
	backup._validate_data_sql(schema, "")
	backup._validate_data_sql(schema, "   \n  ")


def test_validate_data_sql_rejects_non_insert() -> None:
	schema = "CREATE TABLE t (id INTEGER PRIMARY KEY);"
	for bad in (
		"DROP TABLE t;",
		"CREATE TABLE evil (x TEXT);",
		"UPDATE t SET id = 99;",
		"DELETE FROM t;",
		"ATTACH DATABASE 'x.db' AS x;",
		"PRAGMA journal_mode=DELETE;",
	):
		with pytest.raises(HTTPException):
			backup._validate_data_sql(schema, bad)


def test_validate_data_sql_rejects_mismatched_table() -> None:
	schema = "CREATE TABLE t (id INTEGER PRIMARY KEY);"
	with pytest.raises(HTTPException):
		backup._validate_data_sql(
			schema,
			'INSERT INTO "nonexistent" ("id") VALUES (1);',
		)


# ─── Manifest validation ──────────────────────────────────────────────────────


def test_manifest_rejects_missing_and_unsupported(tmp_path: Path) -> None:
	root = tmp_path / "extract"
	(root / "data").mkdir(parents=True)

	with pytest.raises(HTTPException):
		backup._read_backup_manifest(root)  # no manifest

	# format_version=1 (legacy)
	(root / "backup.json").write_text(json.dumps({"format_version": 1}), encoding="utf-8")
	with pytest.raises(HTTPException):
		backup._read_backup_manifest(root)

	# format_version=2 but database="schema_only" (old sub-format)
	(root / "backup.json").write_text(
		json.dumps(
			{
				"format_version": 2,
				"created_at": "2026-06-15T00:00:00+00:00",
				"database": "schema_only",
				"include_tsdb_metrics": False,
			}
		),
		encoding="utf-8",
	)
	with pytest.raises(HTTPException):
		backup._read_backup_manifest(root)


# ─── Structure validation ─────────────────────────────────────────────────────


def test_extracted_structure_rejects_tsdb_when_manifest_disables_it(tmp_path: Path) -> None:
	extracted = tmp_path / "data"
	(extracted / backup._BACKUP_TSDB_DIRNAME).mkdir(parents=True)
	(extracted / "schema.sql").write_text("CREATE TABLE t (id INTEGER);", encoding="utf-8")
	(extracted / "data.sql").write_text("", encoding="utf-8")

	manifest_off = backup.BackupManifest(
		format_version=2,
		created_at="2026-06-15T00:00:00+00:00",
		database="schema_and_data",
		include_tsdb_metrics=False,
		tsdb_range=None,
	)
	with pytest.raises(HTTPException):
		backup._validate_extracted_backup_structure(extracted, manifest_off)

	manifest_on = backup.BackupManifest(
		format_version=2,
		created_at="2026-06-15T00:00:00+00:00",
		database="schema_and_data",
		include_tsdb_metrics=True,
		tsdb_range="30d",
	)
	backup._validate_extracted_backup_structure(extracted, manifest_on)  # ok


def test_extracted_structure_rejects_missing_data_sql(tmp_path: Path) -> None:
	extracted = tmp_path / "data"
	extracted.mkdir(parents=True)
	(extracted / "schema.sql").write_text("CREATE TABLE t (id INTEGER);", encoding="utf-8")
	# data.sql intentionally absent

	manifest = backup.BackupManifest(
		format_version=2,
		created_at="2026-06-15T00:00:00+00:00",
		database="schema_and_data",
		include_tsdb_metrics=False,
		tsdb_range=None,
	)
	with pytest.raises(HTTPException):
		backup._validate_extracted_backup_structure(extracted, manifest)


# ─── Full restore ─────────────────────────────────────────────────────────────


def test_restore_preserves_configuration_data(tmp_path: Path) -> None:
	"""Restore must recreate the schema AND reinsert configuration rows."""
	src_db = tmp_path / "src.db"
	_make_db(src_db)
	schema_sql = backup._export_sqlite_schema(src_db)
	data_sql = backup._export_sqlite_data(src_db)

	data_dir = tmp_path / "data"
	data_dir.mkdir()
	live_db = data_dir / "wirebuddy.db"
	_make_db(live_db, username="stale-admin", setting_value="stale-value")

	# Stale WAL/SHM sidecars must be cleared by a successful restore.
	(data_dir / "wirebuddy.db-wal").write_bytes(b"stale-wal")
	(data_dir / "wirebuddy.db-shm").write_bytes(b"stale-shm")

	extracted = tmp_path / "extracted" / "data"
	extracted.mkdir(parents=True)
	(extracted / "schema.sql").write_text(schema_sql, encoding="utf-8")
	(extracted / "data.sql").write_text(data_sql, encoding="utf-8")

	restored = backup._apply_restored_backup(data_dir, live_db, extracted, schema_sql, data_sql)
	assert "wirebuddy.db" in restored

	assert not (data_dir / "wirebuddy.db-wal").exists()
	assert not (data_dir / "wirebuddy.db-shm").exists()

	conn = sqlite3.connect(str(live_db))
	try:
		tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
		assert {"users", "settings"} <= tables
		# Configuration data is restored.
		assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
		assert conn.execute("SELECT username FROM users").fetchone()[0] == "admin"
		assert conn.execute("SELECT COUNT(*) FROM settings").fetchone()[0] == 1
		assert conn.execute("SELECT value FROM settings WHERE key = 'secret'").fetchone()[0] == ("do-not-export-via-schema")
	finally:
		conn.close()


# ─── Scheduler integration ────────────────────────────────────────────────────


def test_scheduled_backup_uses_persisted_options(tmp_path: Path) -> None:
	"""Integration: the scheduler reads include_tsdb/range from settings and the produced archive's manifest and members reflect them."""
	from app.db import sqlite_runtime as rt
	from app.db.sqlite_schema import init_schema
	from app.db.sqlite_settings import set_setting

	data_dir = tmp_path / "data"
	data_dir.mkdir()
	db_path = data_dir / "wirebuddy.db"

	# The app's own datetime adapter, as sqlite_runtime.connect() installs it;
	# without it set_setting() hits sqlite3's deprecated default adapter.
	rt._ensure_sqlite_adapters()
	conn = sqlite3.connect(str(db_path))
	conn.row_factory = sqlite3.Row
	try:
		init_schema(conn)
		set_setting(conn, backup.SETTING_BACKUP_INCLUDE_TSDB, "1")
		set_setting(conn, backup.SETTING_BACKUP_TSDB_RANGE, "90d")
	finally:
		conn.close()

	series_dir = data_dir / "tsdb" / "network"
	series_dir.mkdir(parents=True)
	(series_dir / "iface_eth0.jsonl").write_text(
		json.dumps({"ts": datetime.now(UTC).isoformat(), "value": {"total": 1}}) + "\n",
		encoding="utf-8",
	)

	result = backup.run_scheduled_backup(data_dir, db_path, SECRET_KEY)
	assert "filename" in result, result

	archive = data_dir / "backup" / result["filename"]
	members = _open_members(archive)
	manifest = json.loads(members["backup.json"])
	assert manifest["database"] == "schema_and_data"
	assert manifest["include_tsdb_metrics"] is True
	assert manifest["tsdb_range"] == "90d"
	assert "data/data.sql" in members
	assert any(name.startswith("data/tsdb/") for name in members)


# ─── scheduled backup time (03:00 UTC, independent of the process zone) ─────
_PROCESS_ZONES = ["UTC", "Europe/Berlin", "America/New_York", "Pacific/Auckland"]


@pytest.fixture
def process_zone(monkeypatch):
	"""Run a test under a given process ``TZ`` and restore it afterwards."""
	import time

	def _set(name: str) -> None:
		monkeypatch.setenv("TZ", name)
		time.tzset()

	yield _set
	monkeypatch.undo()
	time.tzset()


@pytest.mark.parametrize("zone", _PROCESS_ZONES)
def test_backup_delay_ignores_the_process_zone(zone, process_zone):
	from app.tasks.scheduler_config import _seconds_until_backup_time as delay

	process_zone(zone)
	assert delay(now=datetime(2026, 6, 15, 12, 0, tzinfo=UTC)) == 15 * 3600.0
	assert delay(now=datetime(2026, 6, 15, 2, 0, tzinfo=UTC)) == 3600.0


@pytest.mark.parametrize("day", [(2026, 3, 29), (2026, 10, 25), (2026, 3, 8), (2026, 11, 1)])
def test_backup_delay_has_no_dst_jump(day):
	"""The EU and US transition days are ordinary 24 h days in UTC."""
	from app.tasks.scheduler_config import _seconds_until_backup_time as delay

	three = datetime(*day, 3, 0, tzinfo=UTC)
	assert delay(now=three) == 24 * 3600.0
	assert delay(now=three - timedelta(hours=1)) == 3600.0


def test_backup_delay_is_strictly_in_the_future_and_honours_min_gap():
	from app.tasks.scheduler_config import _seconds_until_backup_time as delay

	almost = datetime(2026, 6, 15, 2, 59, 50, tzinfo=UTC)
	assert delay(now=almost) == 10.0
	# Finishing 10 s before 03:00 must not schedule a second run for the same night.
	assert delay(now=almost, min_gap=60.0) == 24 * 3600.0 + 10.0


def test_backup_delay_accepts_non_utc_aware_reference():
	from datetime import timezone

	from app.tasks.scheduler_config import _seconds_until_backup_time as delay

	plus_two = timezone(timedelta(hours=2))
	assert delay(now=datetime(2026, 6, 15, 14, 0, tzinfo=plus_two)) == 15 * 3600.0


def test_backup_runs_at_three_utc_every_day_even_after_a_long_run():
	from app.tasks.scheduler_config import _seconds_until_backup_time as delay

	now = datetime(2026, 3, 26, 12, 0, tzinfo=UTC)
	starts = []
	for day in range(12):
		start = now + timedelta(seconds=delay(now=now, min_gap=60.0))
		starts.append(start)
		# A long run (up to 5 h, beyond the following 03:00 on some days).
		now = start + timedelta(seconds=300 + day * 1500)
	assert all((s.hour, s.minute, s.second) == (3, 0, 0) and s.utcoffset() == timedelta(0) for s in starts)
	assert len({s.date() for s in starts}) == len(starts)  # never twice in one night


def test_scheduler_config_does_not_read_the_process_zone():
	import inspect

	from app.tasks import scheduler_config

	source = inspect.getsource(scheduler_config)
	assert "TZ" not in source.replace("UTC", "")
	assert "zoneinfo" not in source.lower()


# ─── Cancellation ─────────────────────────────────────────────────────────────
def test_run_blocking_without_timeout_holds_cancellation_until_worker_finishes() -> None:
	"""A cancelled caller must not return (and release locks) while its worker still runs."""
	import asyncio
	import threading

	release = threading.Event()
	started = threading.Event()
	finished = threading.Event()

	def worker() -> None:
		started.set()
		release.wait(5)
		finished.set()

	async def scenario() -> tuple[bool, bool]:
		task = asyncio.create_task(backup._run_blocking(worker, timeout=None, operation="test"))
		await asyncio.to_thread(started.wait, 5)
		task.cancel()
		await asyncio.sleep(0.1)
		still_pending = not task.done()
		release.set()
		with pytest.raises(asyncio.CancelledError):
			await task
		return still_pending, finished.is_set()

	still_pending, worker_finished = asyncio.run(scenario())
	assert still_pending
	assert worker_finished


def test_cancelled_upload_leaves_no_temp_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	"""CancelledError (a BaseException) mid-upload must still remove the temp file."""
	import asyncio
	import tempfile

	monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

	class _StallingUpload:
		filename = "wirebuddy_backup_20260101_000000_" + "0" * backup._BACKUP_HMAC_HEX_LENGTH + ".tar.gz"

		def __init__(self) -> None:
			self.reads = 0
			self.stalled = asyncio.Event()

		async def read(self, size: int) -> bytes:
			self.reads += 1
			if self.reads == 1:
				return b"\x1f\x8b" + b"\0" * (size - 2)
			self.stalled.set()
			await asyncio.sleep(3600)
			return b""

	def archives() -> list[Path]:
		return list(tmp_path.glob("*.tar.gz"))

	async def scenario() -> None:
		upload = _StallingUpload()
		task = asyncio.create_task(backup._receive_and_verify_upload(upload, "secret"))
		await upload.stalled.wait()
		assert archives()
		task.cancel()
		with pytest.raises(asyncio.CancelledError):
			await task

	asyncio.run(scenario())
	assert not archives()


def _restore_into(tmp_path: Path, src_db: Path) -> Path:
	schema_sql = backup._export_sqlite_schema(src_db)
	data_sql = backup._export_sqlite_data(src_db)
	data_dir = tmp_path / "data"
	data_dir.mkdir()
	live_db = data_dir / "wirebuddy.db"
	extracted = tmp_path / "extracted" / "data"
	extracted.mkdir(parents=True)
	backup._apply_restored_backup(data_dir, live_db, extracted, schema_sql, data_sql)
	return live_db


def test_restore_keeps_hooks_auto_and_derives_it_for_backups_without_the_column(tmp_path: Path) -> None:
	"""A v2 backup keeps hooks_auto; an older backup without it is flagged by the migration on the next start."""
	from app.db import sqlite_runtime as rt
	from app.db.sqlite_schema import init_schema
	from app.utils.wireguard_hooks import build_default_firewall_rules

	up, down = build_default_firewall_rules("10.13.13.0/24", None, "ens3")

	new_db = tmp_path / "new.db"
	new_conn = sqlite3.connect(str(new_db))
	new_conn.row_factory = sqlite3.Row
	try:
		init_schema(new_conn)
		new_conn.execute(
			"INSERT INTO interfaces (name, private_key, public_key, address, post_up, post_down, hooks_auto, created_at, updated_at)"
			" VALUES ('wg0', 'k', 'p', '10.13.13.1/24', ?, ?, 1, '2026-01-01', '2026-01-01')",
			(up, down),
		)
		new_conn.commit()
	finally:
		new_conn.close()
	(tmp_path / "v2").mkdir()
	live = _restore_into(tmp_path / "v2", new_db)
	restored = sqlite3.connect(str(live))
	try:
		assert restored.execute("SELECT hooks_auto, post_up FROM interfaces").fetchone() == (1, up)
	finally:
		restored.close()

	old_db = tmp_path / "old.db"
	old_conn = sqlite3.connect(str(old_db))
	try:
		old_conn.execute(
			"CREATE TABLE interfaces (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, private_key TEXT NOT NULL,"
			" public_key TEXT NOT NULL, address TEXT NOT NULL, address6 TEXT, listen_port INTEGER NOT NULL DEFAULT 51820,"
			" client_endpoint_port INTEGER, dns TEXT, post_up TEXT, post_down TEXT, is_enabled INTEGER NOT NULL DEFAULT 1,"
			" show_on_dashboard INTEGER NOT NULL DEFAULT 1, created_at timestamp NOT NULL, updated_at timestamp NOT NULL)"
		)
		for name, hook in (("wg0", up), ("wg1", "iptables -A FORWARD -i %i -j ACCEPT")):
			old_conn.execute(
				"INSERT INTO interfaces (name, private_key, public_key, address, post_up, post_down, created_at, updated_at)"
				" VALUES (?, 'k', 'p', '10.13.13.1/24', ?, ?, '2026-01-01', '2026-01-01')",
				(name, hook, down),
			)
		old_conn.commit()
	finally:
		old_conn.close()
	(tmp_path / "v1").mkdir()
	live = _restore_into(tmp_path / "v1", old_db)
	rt._ensure_sqlite_adapters()
	conn = sqlite3.connect(str(live), detect_types=sqlite3.PARSE_DECLTYPES)
	conn.row_factory = sqlite3.Row
	try:
		assert conn.execute("SELECT COUNT(*) FROM interfaces").fetchone()[0] == 2
		init_schema(conn)
		flags = {r["name"]: r["hooks_auto"] for r in conn.execute("SELECT name, hooks_auto FROM interfaces")}
		assert flags == {"wg0": 1, "wg1": 0}
	finally:
		conn.close()


def test_restore_leaves_the_applied_hook_snapshot_alone(tmp_path: Path) -> None:
	"""A restore replaces the database only; the snapshot of a still running interface must stay usable."""
	from app.api.wireguard_utils import applied_snapshot_path, wg_quick_down_target
	from app.db.sqlite_schema import init_schema

	conf_dir = tmp_path / "wg"
	snapshot = applied_snapshot_path("wg0", conf_dir)
	snapshot.parent.mkdir(parents=True)
	snapshot.write_text("[Interface]\nPostDown = iptables -D FORWARD -i wg0 -j ACCEPT\n")
	before = snapshot.read_text()
	src_db = tmp_path / "src.db"
	src = sqlite3.connect(str(src_db))
	try:
		init_schema(src)
		src.commit()
	finally:
		src.close()
	_restore_into(tmp_path, src_db)
	assert snapshot.read_text() == before
	assert wg_quick_down_target("wg0", conf_dir) == str(snapshot)
