#!/usr/bin/env python3
#
# app/dns/ingestion_daemon.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""DNS ingestion pipeline orchestrator."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import queue
import time
from collections.abc import Callable
from pathlib import Path

from .ingestion_tailer import OffsetTracker, TailItem, UnboundLogTailer
from .ingestion_writer import DnsTsdbWriter

_log = logging.getLogger(__name__)

DNS_QUEUE_SIZE = 50_000  # Backpressure threshold
SHUTDOWN_TIMEOUT = 10.0  # Seconds to wait for writer drain on shutdown
QUEUE_PRESSURE_THRESHOLD = 0.8  # Log warning when queue exceeds this fraction

__all__ = ["run_dns_ingestion"]


async def run_dns_ingestion(
	log_path: Path,
	offset_path: Path,
	dns_dir: Path,
	blocked_domains_func: Callable[[], set[str]],
	retention_days_func: Callable[[], int] | None = None,
	dns_logging_disabled_ips_func: Callable[[], set[str]] | None = None,
	tsdb_dir: Path | None = None,
) -> None:
	"""Start DNS ingestion pipeline (runs until cancelled).

	Architecture:
	- Uses queue.Queue (not asyncio.Queue) because both tailer and writer
	  run blocking I/O in thread pool via asyncio.to_thread()
	- This is a Thread→Thread bridge pattern, not async→async

	Shutdown semantics:
	- On cancellation, tailer is stopped first (no new data)
	- Writer drains remaining queue (checks stop_event + q.empty())
	- SHUTDOWN_TIMEOUT bounds how long this coroutine *waits* for the writer.
	  It does NOT forcibly stop the writer's in-flight blocking work: the
	  writer awaits its DB/file I/O via asyncio.to_thread(), and a thread
	  call cannot be pre-empted once started. On timeout, the writer task is
	  cancelled and awaited again with the same bound; if the underlying
	  thread call is genuinely stuck (e.g. fsync on a hung mount) it may
	  still be running, and touching files/offsets, after this function
	  returns. The writer itself skips its own final flush when cancelled
	  (see DnsTsdbWriter.run()) so a timed-out shutdown does not attempt an
	  additional unbounded write on top of this.

	Backpressure:
	- Queue is bounded (DNS_QUEUE_SIZE)
	- Tailer blocks on q.put() when queue is full (runs in thread, safe to block)
	- This preserves data integrity over throughput

	Args:
		log_path: Unbound queries.log path
		offset_path: Persistent offset file
		dns_dir: DNS base directory
		blocked_domains_func: Callable that returns set of blocked domains
		retention_days_func: Callable that returns DNS log retention days
		dns_logging_disabled_ips_func: Callable that returns set of IPs with DNS logging disabled
		tsdb_dir: Optional TSDB directory for aggregated metrics (enables fast trend queries)
	"""
	q: queue.Queue[TailItem] = queue.Queue(maxsize=DNS_QUEUE_SIZE)
	offset_tracker = OffsetTracker(offset_path)
	stop_event = asyncio.Event()

	tailer = UnboundLogTailer(log_path, offset_tracker, stop_event)
	writer = DnsTsdbWriter(
		dns_dir,
		blocked_domains_func,
		retention_days_func,
		offset_tracker,
		stop_event,
		dns_logging_disabled_ips_func,
		tsdb_dir,
	)

	tailer_task = asyncio.create_task(tailer.start(q), name="dns-ingest-tailer")
	writer_task = asyncio.create_task(writer.run(q), name="dns-ingest-writer")

	# Monitor queue pressure periodically
	monitor_task = asyncio.create_task(_monitor_queue_pressure(q, stop_event), name="dns-ingest-monitor")

	try:
		# FIRST_COMPLETED (not FIRST_EXCEPTION): both workers are designed to run
		# forever until stop_event is set, so either finishing at all — even a
		# normal return with no exception — is itself the failure signal.
		# FIRST_EXCEPTION treats a normal return as equivalent to ALL_COMPLETED
		# and would keep waiting on the other task forever, leaving half the
		# pipeline silently dead.
		done, pending = await asyncio.wait(
			[tailer_task, writer_task],
			return_when=asyncio.FIRST_COMPLETED,
		)

		# Signal shutdown BEFORE cancelling the surviving task. The tailer runs
		# via asyncio.to_thread(), so Task.cancel() cannot interrupt its thread
		# mid-blocking-put(): if the writer died, nothing drains the queue and
		# the tailer thread would otherwise loop forever on queue.Full. Setting
		# stop_event first lets _put_with_shutdown() observe it on its next
		# bounded put() and exit, so the cancel() below actually completes.
		stop_event.set()

		finished = next(iter(done))
		for pending_task in pending:
			pending_task.cancel()

		if finished.cancelled():
			raise asyncio.CancelledError

		if exc := finished.exception():
			_log.error("DNS ingestion task failed: %s", finished.get_name())
			raise exc

		raise RuntimeError(f"DNS ingestion worker exited unexpectedly: {finished.get_name()}")

	except asyncio.CancelledError:
		_log.info("DNS ingestion shutdown requested")

		# Signal graceful stop
		stop_event.set()

		# Stop tailer first (no new data)
		if not tailer_task.done():
			tailer_task.cancel()
			with contextlib.suppress(asyncio.CancelledError):
				await tailer_task

		# Let writer drain remaining queue with timeout
		if not writer_task.done():
			try:
				await asyncio.wait_for(writer_task, timeout=SHUTDOWN_TIMEOUT)
				_log.info("DNS writer drained successfully")
			except TimeoutError:
				_log.warning("DNS writer drain timeout, forcing cancellation (may lose last batch)")
				writer_task.cancel()
				# NOTE: writer.run() awaits blocking work via asyncio.to_thread(),
				# which cannot be pre-empted mid-call — cancellation only takes
				# effect once the in-flight thread call returns on its own.
				# This second bounded wait keeps a genuinely stuck thread (e.g.
				# fsync on a hung mount) from blocking shutdown indefinitely,
				# but it does not forcibly terminate that thread; it may still
				# be running (and touching files/offsets) after this returns.
				with contextlib.suppress(asyncio.CancelledError, TimeoutError):
					await asyncio.wait_for(writer_task, timeout=SHUTDOWN_TIMEOUT)

		# Clean up monitor
		monitor_task.cancel()
		with contextlib.suppress(asyncio.CancelledError):
			await monitor_task

		raise

	finally:
		# Defensive: ensure the shared stop_event is set on every exit path so a
		# thread blocked in _put_with_shutdown() always observes it and the
		# cancel()/gather() below can complete instead of hanging.
		stop_event.set()
		# Ensure all tasks are cleaned up
		for task in (tailer_task, writer_task, monitor_task):
			if not task.done():
				task.cancel()
		await asyncio.gather(tailer_task, writer_task, monitor_task, return_exceptions=True)


async def _monitor_queue_pressure(q: queue.Queue[TailItem], stop_event: asyncio.Event) -> None:
	"""Monitor queue pressure and log warnings when near capacity."""
	threshold = int(DNS_QUEUE_SIZE * QUEUE_PRESSURE_THRESHOLD)
	last_warning = 0.0
	warning_interval = 30.0  # seconds between warnings

	while not stop_event.is_set():
		try:
			size = q.qsize()
			if size >= threshold:
				now = time.monotonic()
				if now - last_warning > warning_interval:
					_log.warning("DNS ingestion queue pressure high: %d/%d (%.1f%%)", size, DNS_QUEUE_SIZE, 100 * size / DNS_QUEUE_SIZE)
					last_warning = now
			await asyncio.sleep(1.0)
		except Exception:
			# Don't let monitor crash the pipeline
			_log.exception("DNS queue monitor error")
			await asyncio.sleep(5.0)
