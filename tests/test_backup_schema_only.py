#!/usr/bin/env python3
#
# tests/test_backup_schema_only.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Tests for the schema-and-data (format v3, v2 restorable) backup archive.

These tests exercise the pure functions in ``app.api.backup`` without booting
the FastAPI app: schema export, data export, archive creation, tar validation,
manifest handling, metrics stores (range, verification, restore) and the configuration restore.
"""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.api import backup
from app.db import tsdb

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
		assert manifest["format_version"] == 3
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


def _write_metrics(data_dir: Path) -> Path:
	"""Fill the metrics stores of *data_dir* with one old and one recent point."""
	metrics = data_dir / "metrics"
	metrics.mkdir(mode=0o700, exist_ok=True)
	now = datetime.now(UTC)
	name = tsdb.peer_series_name("A" * 43 + "=", "rx_bytes")
	tsdb.write_points(metrics, tsdb.Store.METRICS, name, [(now - timedelta(days=200), 1), (now - timedelta(days=3), 2)], tsdb.SeriesKind.COUNTER)
	tsdb.write_points(metrics, tsdb.Store.DNS, tsdb.dns_series_name("queries_total"), [(now - timedelta(hours=2), 9)])
	return metrics


def _metric_values(metrics: Path, store: tsdb.Store, name: str) -> list[float]:
	start = datetime(2000, 1, 1, tzinfo=UTC)
	return [p.value for p in tsdb.read_points(metrics, store, name, start, datetime.now(UTC) + timedelta(days=1))]


@pytest.fixture
def stores():
	opened: list[Path] = []
	yield opened
	for path in opened:
		tsdb.close_all(path)


def _extract(archive: Path, root: Path) -> tuple[Path, backup.BackupManifest]:
	with tarfile.open(archive, mode="r:gz") as tar:
		backup._safe_tar_extract(tar, root)
	return root / "data", backup._read_backup_manifest(root)


def test_archive_with_metrics_carries_verified_range_limited_stores(tmp_path: Path, stores: list[Path]) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)
	metrics = _write_metrics(tmp_path)
	stores.append(metrics)
	archive, _filename, _size = backup._create_backup_archive(tmp_path, db, SECRET_KEY, _opts(True, "30d"))
	try:
		members = _open_members(archive)
		expected = {f"data/metrics/{store.value}.db" for store in tsdb.Store}
		assert expected <= set(members)
		manifest = json.loads(members["backup.json"])
		assert manifest["metrics_format"] == "tsdb-sqlite-v1"
		listed = {entry["name"]: entry for entry in manifest["metrics_files"]}
		assert set(listed) == {store.value for store in tsdb.Store}
		for name, entry in listed.items():
			blob = members[f"data/metrics/{name}.db"]
			assert entry["size"] == len(blob)
			assert entry["sha256"] == hashlib.sha256(blob).hexdigest()
		# The live stores stay writable and untouched by the export.
		assert _metric_values(metrics, tsdb.Store.METRICS, tsdb.peer_series_name("A" * 43 + "=", "rx_bytes")) == [1.0, 2.0]
		extracted_data, parsed = _extract(archive, tmp_path / "x")
		assert backup._verify_metrics_part(extracted_data, parsed) == extracted_data / "metrics"
	finally:
		archive.unlink(missing_ok=True)
	copy = tmp_path / "copy"
	copy.mkdir(mode=0o700)
	for store in tsdb.Store:
		(copy / f"{store.value}.db").write_bytes((extracted_data / "metrics" / f"{store.value}.db").read_bytes())
		(copy / f"{store.value}.db").chmod(0o600)
	stores.append(copy)
	assert _metric_values(copy, tsdb.Store.METRICS, tsdb.peer_series_name("A" * 43 + "=", "rx_bytes")) == [2.0]
	assert _metric_values(copy, tsdb.Store.DNS, tsdb.dns_series_name("queries_total")) == [9.0]


def test_metrics_round_trip_replaces_live_stores_and_keeps_them_usable(tmp_path: Path, stores: list[Path]) -> None:
	src = tmp_path / "src"
	src.mkdir()
	src_db = src / "wirebuddy.db"
	_make_db(src_db)
	stores.append(_write_metrics(src))
	archive, _f, _s = backup._create_backup_archive(src, src_db, SECRET_KEY, _opts(True, "1y"))
	extracted_data, manifest = _extract(archive, tmp_path / "x")
	archive.unlink(missing_ok=True)
	backup._validate_extracted_backup_structure(extracted_data, manifest)
	assert backup._verify_metrics_part(extracted_data, manifest) is not None
	schema_sql = backup._read_schema_sql(extracted_data)
	data_sql = backup._read_data_sql(extracted_data)
	live = tmp_path / "live"
	live.mkdir()
	live_db = live / "wirebuddy.db"
	_make_db(live_db, username="stale")
	live_metrics = live / "metrics"
	live_metrics.mkdir(mode=0o700)
	stores.append(live_metrics)
	tsdb.write_points(live_metrics, tsdb.Store.METRICS, "peer/stale/rx_bytes", [(datetime.now(UTC), 5)])
	restored = backup._apply_restored_backup(live, live_db, extracted_data, schema_sql, data_sql, restore_metrics=True)
	assert restored == ["wirebuddy.db", "metrics"]
	name = tsdb.peer_series_name("A" * 43 + "=", "rx_bytes")
	assert _metric_values(live_metrics, tsdb.Store.METRICS, name) == [1.0, 2.0]
	assert _metric_values(live_metrics, tsdb.Store.METRICS, "peer/stale/rx_bytes") == []
	assert all(path.stat().st_mode & 0o777 == 0o600 for path in live_metrics.glob("*.db"))
	assert live_metrics.stat().st_mode & 0o777 == 0o700
	# The reopened store accepts new writes.
	assert tsdb.write_points(live_metrics, tsdb.Store.DNS, tsdb.dns_series_name("queries_total"), [(datetime.now(UTC), 1)]) == 1


def test_failed_metrics_swap_rolls_back_database_and_metrics(tmp_path: Path, stores: list[Path], monkeypatch: pytest.MonkeyPatch) -> None:
	src = tmp_path / "src"
	src.mkdir()
	src_db = src / "wirebuddy.db"
	_make_db(src_db)
	stores.append(_write_metrics(src))
	archive, _f, _s = backup._create_backup_archive(src, src_db, SECRET_KEY, _opts(True, "1y"))
	extracted_data, manifest = _extract(archive, tmp_path / "x")
	archive.unlink(missing_ok=True)
	backup._verify_metrics_part(extracted_data, manifest)
	live = tmp_path / "live"
	live.mkdir()
	live_db = live / "wirebuddy.db"
	_make_db(live_db, username="keep-me")
	live_metrics = live / "metrics"
	live_metrics.mkdir(mode=0o700)
	stores.append(live_metrics)
	tsdb.write_points(live_metrics, tsdb.Store.METRICS, "peer/live/rx_bytes", [(datetime.now(UTC), 5)])
	# Corrupt a staged store after verification: reopening it must fail and undo the swap.
	staged = extracted_data / "metrics" / "network.db"
	staged.write_bytes(b"not a store" * 200)
	with pytest.raises(HTTPException) as exc:
		backup._apply_restored_backup(
			live, live_db, extracted_data, backup._read_schema_sql(extracted_data), backup._read_data_sql(extracted_data), restore_metrics=True
		)
	assert exc.value.status_code == 500
	conn = sqlite3.connect(str(live_db))
	try:
		assert conn.execute("SELECT username FROM users").fetchone()[0] == "keep-me"
	finally:
		conn.close()
	assert len(_metric_values(live_metrics, tsdb.Store.METRICS, "peer/live/rx_bytes")) == 1


def test_tampered_missing_and_partial_metrics_are_rejected(tmp_path: Path, stores: list[Path]) -> None:
	db = tmp_path / "wirebuddy.db"
	_make_db(db)
	stores.append(_write_metrics(tmp_path))
	archive, _f, _s = backup._create_backup_archive(tmp_path, db, SECRET_KEY, _opts(True, "30d"))
	try:
		# Altered content: the recorded checksum no longer matches.
		extracted_data, manifest = _extract(archive, tmp_path / "tamper")
		target = extracted_data / "metrics" / "dns.db"
		target.write_bytes(target.read_bytes() + b"x")
		with pytest.raises(HTTPException) as exc:
			backup._verify_metrics_part(extracted_data, manifest)
		assert exc.value.status_code == 400
		# Matching checksum but not a valid store: the store verification refuses it.
		extracted_data, manifest = _extract(archive, tmp_path / "foreign")
		blob = b"x" * 4096
		(extracted_data / "metrics" / "dns.db").write_bytes(blob)
		manifest.metrics_files = [
			entry.model_copy(update={"size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}) if entry.name == "dns" else entry
			for entry in manifest.metrics_files
		]
		with pytest.raises(HTTPException) as exc:
			backup._verify_metrics_part(extracted_data, manifest)
		assert exc.value.status_code == 400
		# A listed member that is missing from the archive.
		extracted_data, manifest = _extract(archive, tmp_path / "missing")
		(extracted_data / "metrics" / "speedtest.db").unlink()
		with pytest.raises(HTTPException) as exc:
			backup._validate_extracted_backup_structure(extracted_data, manifest)
		assert exc.value.status_code == 400
		# An unlisted extra member.
		extracted_data, manifest = _extract(archive, tmp_path / "extra")
		(extracted_data / "metrics" / "extra.db").write_bytes(b"x")
		with pytest.raises(HTTPException):
			backup._validate_extracted_backup_structure(extracted_data, manifest)
	finally:
		archive.unlink(missing_ok=True)


def test_manifest_rejects_empty_and_partial_metrics_listing() -> None:
	entry = {"size": 1, "sha256": "0" * 64}
	base = {"format_version": 3, "created_at": "2026-06-15T00:00:00+00:00", "database": "schema_and_data", "include_tsdb_metrics": True, "tsdb_range": "30d"}
	with pytest.raises(ValueError):
		backup.BackupManifest.model_validate({**base, "metrics_format": "tsdb-sqlite-v1", "metrics_files": []})
	with pytest.raises(ValueError):
		backup.BackupManifest.model_validate({**base, "metrics_format": "tsdb-sqlite-v1", "metrics_files": [{"name": "metrics", **entry}]})
	full = [{"name": store.value, **entry} for store in tsdb.Store]
	assert backup.BackupManifest.model_validate({**base, "metrics_format": "tsdb-sqlite-v1", "metrics_files": full}).format_version == 3
	with pytest.raises(ValueError):
		backup.BackupManifest.model_validate({**base, "format_version": 2, "metrics_format": "tsdb-sqlite-v1", "metrics_files": full})


def test_v2_backup_with_old_metrics_restores_configuration_and_skips_metrics(tmp_path: Path, stores: list[Path]) -> None:
	"""A v2 archive (JSONL metrics under data/tsdb) is built from literal members, as the old code wrote it."""
	src_db = tmp_path / "src.db"
	_make_db(src_db)
	schema_sql = backup._export_sqlite_schema(src_db)
	data_sql = backup._export_sqlite_data(src_db)
	manifest_v2 = {
		"format_version": 2,
		"created_at": "2026-06-15T00:00:00+00:00",
		"database": "schema_and_data",
		"include_tsdb_metrics": True,
		"tsdb_range": "30d",
	}
	archive = tmp_path / "old.tar.gz"
	members = {
		"backup.json": json.dumps(manifest_v2).encode(),
		"data/schema.sql": schema_sql.encode(),
		"data/data.sql": data_sql.encode(),
		"data/tsdb/network/iface_eth0.jsonl": b'{"ts": "2026-06-14T00:00:00+00:00", "value": {"total": 2}}\n',
	}
	with tarfile.open(archive, mode="w:gz") as tar:
		for name, blob in members.items():
			info = tarfile.TarInfo(name)
			info.size = len(blob)
			tar.addfile(info, io.BytesIO(blob))
	extracted_data, manifest = _extract(archive, tmp_path / "x")
	backup._validate_extracted_backup_structure(extracted_data, manifest)
	assert backup._verify_metrics_part(extracted_data, manifest) is None
	notices = backup._restore_notices(manifest)
	assert len(notices) == 1 and "old format" in notices[0] and "not restored" in notices[0]
	live = tmp_path / "live"
	live.mkdir()
	live_db = live / "wirebuddy.db"
	_make_db(live_db, username="stale")
	live_metrics = live / "metrics"
	live_metrics.mkdir(mode=0o700)
	stores.append(live_metrics)
	tsdb.write_points(live_metrics, tsdb.Store.METRICS, "peer/live/rx_bytes", [(datetime.now(UTC), 5)])
	restored = backup._apply_restored_backup(live, live_db, extracted_data, backup._read_schema_sql(extracted_data), backup._read_data_sql(extracted_data))
	assert restored == ["wirebuddy.db"]
	conn = sqlite3.connect(str(live_db))
	try:
		assert conn.execute("SELECT username FROM users").fetchone()[0] == "admin"
	finally:
		conn.close()
	# Neither imported nor removed: the live metrics are as before, nothing appears under data/tsdb.
	assert len(_metric_values(live_metrics, tsdb.Store.METRICS, "peer/live/rx_bytes")) == 1
	assert not (live / "tsdb").exists()
	assert backup._restore_notices(backup.BackupManifest.model_validate({**manifest_v2, "include_tsdb_metrics": False, "tsdb_range": None})) == []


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


def test_sql_validators_reject_second_statement_on_one_line() -> None:
	"""A line that passes the prefix check but chains another statement is rejected, not executed."""
	for smuggled in (
		"CREATE TABLE a (x INTEGER); DROP TABLE a;",
		"CREATE TABLE a (x INTEGER); ATTACH DATABASE 'x.db' AS x;",
		"CREATE TABLE a (x INTEGER); PRAGMA journal_mode=WAL;",
	):
		with pytest.raises(HTTPException) as schema_exc:
			backup._validate_schema_sql(smuggled)
		assert schema_exc.value.status_code == 400
	schema = "CREATE TABLE t (id INTEGER PRIMARY KEY);"
	with pytest.raises(HTTPException) as data_exc:
		backup._validate_data_sql(schema, 'INSERT INTO "t" ("id") VALUES (1); DROP TABLE t;')
	assert data_exc.value.status_code == 400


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


def test_restored_database_is_private(tmp_path: Path) -> None:
	src_db = tmp_path / "src.db"
	_make_db(src_db)
	live_db = _restore_into(tmp_path, src_db)
	assert live_db.stat().st_mode & 0o777 == 0o600


def test_restore_endpoint_runs_with_a_real_admin_session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
	"""The restore route takes the exclusive guard while its auth dependency holds neither guard nor connection."""
	import secrets

	from fastapi.testclient import TestClient

	from app import main
	from app.db.sqlite_auth import create_auth_token
	from app.db.sqlite_runtime import close_connection, connect
	from app.db.sqlite_schema import init_schema
	from app.db.sqlite_users import create_user
	from app.utils.time import utcnow

	monkeypatch.setenv("WIREBUDDY_SECRET_KEY", "x" * 48)
	monkeypatch.setenv("WIREBUDDY_DATA_DIR", str(tmp_path))
	monkeypatch.setattr(backup.os, "kill", lambda *_: None)  # restart_app would SIGTERM pytest
	app = main.create_app()
	token = secrets.token_urlsafe(32)
	conn = connect(app.state.db_path)
	try:
		init_schema(conn)
		user_id = create_user(conn, "restore-admin", "correct horse battery", is_admin=True)
		assert user_id is not None
		expires = utcnow() + timedelta(hours=1)
		create_auth_token(conn, user_id, token, expires, expires)
	finally:
		close_connection(conn)
	archive, filename, _size = backup._create_backup_archive(
		app.state.cfg.data_dir,
		app.state.db_path,
		app.state.cfg.secret_key,
		_opts(),
	)
	try:
		client = TestClient(app, raise_server_exceptions=False)
		with archive.open("rb") as handle:
			response = client.post(
				"/api/backup/restore",
				data={"password": "correct horse battery"},
				files={"file": (filename, handle, "application/gzip")},
				headers={"Authorization": f"Bearer {token}"},
			)
	finally:
		archive.unlink(missing_ok=True)
	assert response.status_code == 200, response.text
	assert "wirebuddy.db" in response.json()["data"]["restored"]


# ─── Scheduler integration ────────────────────────────────────────────────────


def test_scheduled_backup_uses_persisted_options(tmp_path: Path, stores: list[Path]) -> None:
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

	stores.append(_write_metrics(data_dir))
	result = backup.run_scheduled_backup(data_dir, db_path, SECRET_KEY)
	assert "filename" in result, result

	archive = data_dir / "backup" / result["filename"]
	members = _open_members(archive)
	manifest = json.loads(members["backup.json"])
	assert manifest["database"] == "schema_and_data"
	assert manifest["include_tsdb_metrics"] is True
	assert manifest["tsdb_range"] == "90d"
	assert "data/data.sql" in members
	assert any(name.startswith("data/metrics/") for name in members)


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
