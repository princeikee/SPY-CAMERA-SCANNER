"""Shared scan lifecycle.

Extracted from ``server.py`` so the cloud API and the local scanner agent run
scans through exactly the same code path. The scanner engine itself is
untouched - this only owns the queued -> running -> terminal state machine,
concurrency limiting, cancellation and persistence.

Lifecycle: queued -> running -> completed | failed | cancelled.
Every terminal state is persisted and dropped from memory.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

import db
from config import settings
from scanner import net
from scanner.engine import ScanCancelled, run_scan
from scanner.models import ScanPhase, ScanStatus, new_id, utc_now

logger = logging.getLogger(__name__)


class ScanRun:
    """In-memory state for a scan that is still running."""

    def __init__(self, scan_id: str, subnet: str, interface: str) -> None:
        self.id = scan_id
        self.subnet = subnet
        self.interface = interface
        self.started_at = utc_now()
        self.status = ScanStatus.QUEUED
        self.phase = ScanPhase.QUEUED
        self.progress = 0
        self.logs: List[str] = []
        self.cancel_event = asyncio.Event()
        self.task: Optional[asyncio.Task] = None
        self.error: Optional[str] = None
        self.capabilities: List[dict] = []
        # Finished scan document. Set the moment the scan reaches a terminal
        # state, *before* persistence, so a poll that arrives during the
        # save-and-evict window still sees the full result rather than a
        # "completed" snapshot with an empty device list.
        self.result: Optional[Dict[str, Any]] = None

    def log(self, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.logs.append(f"[{stamp}] {message}")
        if len(self.logs) > settings.max_log_lines:
            del self.logs[: len(self.logs) - settings.max_log_lines]

    def snapshot(self) -> Dict[str, Any]:
        """Current view of the scan.

        Once finished, always the complete result. A terminal status must
        never be reported alongside an empty device list, or a client will
        stop polling and conclude the network is empty.
        """
        if self.result is not None:
            return dict(self.result)

        return {
            "id": self.id,
            "subnet": self.subnet,
            "interface": self.interface,
            "started_at": self.started_at,
            "completed_at": None,
            "status": self.status.value,
            "phase": self.phase.value,
            "progress": self.progress,
            "total_devices": 0,
            "cameras_found": 0,
            "high_risk_count": 0,
            "devices": [],
            "scan_engine": "pipeline",
            "capabilities": list(self.capabilities),
            "logs": list(self.logs),
            "error": self.error,
        }


class ScanLimitError(RuntimeError):
    """Raised when too many scans are already running."""


class ScanManager:
    """Owns running scans and their lifecycle."""

    def __init__(self, source: str = "local") -> None:
        # `source` is recorded on stored scans so history can distinguish a
        # scan performed by the local agent from one imported elsewhere.
        self.source = source
        self.active: Dict[str, ScanRun] = {}

    # -- queries ---------------------------------------------------------
    def running(self) -> List[ScanRun]:
        return [
            run for run in self.active.values()
            if run.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}
        ]

    def get(self, scan_id: str) -> Optional[ScanRun]:
        return self.active.get(scan_id)

    # -- commands --------------------------------------------------------
    def start(self, subnet: str, interface: Optional[str]) -> ScanRun:
        """Queue a scan. The caller must have validated the target already."""
        if len(self.running()) >= settings.max_concurrent_scans:
            raise ScanLimitError(
                f"{len(self.running())} scan(s) already running "
                f"(limit {settings.max_concurrent_scans})"
            )

        run = ScanRun(scan_id=new_id(), subnet=subnet, interface=interface or "auto")
        run.log(f"Scan queued for {subnet}")
        self.active[run.id] = run
        # Keep a strong reference: a bare create_task can be garbage collected.
        run.task = asyncio.create_task(self._execute(run))
        return run

    def cancel(self, scan_id: str) -> Optional[ScanRun]:
        run = self.active.get(scan_id)
        if not run:
            return None
        run.cancel_event.set()
        run.log("Cancellation requested")
        return run

    async def shutdown(self) -> None:
        """Cancel everything in flight so the process can exit cleanly."""
        for run in list(self.active.values()):
            run.cancel_event.set()
            if run.task and not run.task.done():
                run.task.cancel()
        tasks = [run.task for run in self.active.values() if run.task]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    # -- execution -------------------------------------------------------
    async def _execute(self, run: ScanRun) -> None:
        run.status = ScanStatus.RUNNING
        run.log(f"Scan started on {run.subnet}")

        def on_progress(phase: ScanPhase, progress: int, message: str) -> None:
            run.phase = phase
            run.progress = progress
            run.log(message)

        scan_doc: Optional[Dict[str, Any]] = None

        try:
            devices, context = await run_scan(
                subnet=run.subnet,
                interface_name=run.interface,
                cancel_event=run.cancel_event,
                progress_cb=on_progress,
            )

            completed_at = utc_now()
            run.phase = ScanPhase.PERSISTENCE
            run.progress = 96
            run.capabilities = [cap.to_dict() for cap in context.capabilities.values()]

            payloads: List[Dict[str, Any]] = []
            new_devices = 0
            for device in devices:
                payload = device.to_dict()
                history = await asyncio.to_thread(
                    db.record_sighting, payload, run.id, completed_at
                )
                payload["first_seen"] = history["first_seen"]
                payload["last_seen"] = history["last_seen"]
                payload["sighting_count"] = history["sighting_count"]
                if history["is_new"]:
                    new_devices += 1
                payloads.append(payload)

            if new_devices:
                run.log(f"{new_devices} device(s) seen on this network for the first time")

            cameras = [d for d in payloads if d["camera_confidence"] >= 60]
            high_risk = [d for d in payloads if d["risk_score"] >= 45]

            run.progress = 100
            run.phase = ScanPhase.DONE
            run.status = ScanStatus.COMPLETED
            run.log(
                f"Scan complete: {len(payloads)} devices, {len(cameras)} likely camera(s), "
                f"{len(high_risk)} with elevated risk"
            )

            scan_doc = {
                "id": run.id,
                "subnet": context.subnet,
                "interface": context.interface.name if context.interface else (run.interface or "auto"),
                "started_at": run.started_at,
                "completed_at": completed_at,
                "status": ScanStatus.COMPLETED.value,
                "phase": ScanPhase.DONE.value,
                "progress": 100,
                "total_devices": len(payloads),
                "cameras_found": len(cameras),
                "high_risk_count": len(high_risk),
                "devices": payloads,
                "scan_engine": "pipeline",
                "source": self.source,
                "capabilities": run.capabilities,
                "logs": list(run.logs),
                "error": None,
            }
            run.result = scan_doc

        except ScanCancelled:
            run.status = ScanStatus.CANCELLED
            run.log("Scan cancelled")
            scan_doc = self._terminal_doc(run, ScanStatus.CANCELLED, utc_now())

        except net.TargetValidationError as exc:
            run.status = ScanStatus.FAILED
            run.error = str(exc)
            run.log(f"Scan rejected: {exc}")
            scan_doc = self._terminal_doc(run, ScanStatus.FAILED, utc_now(), str(exc))

        except asyncio.CancelledError:
            run.status = ScanStatus.CANCELLED
            run.log("Scan task cancelled")
            scan_doc = self._terminal_doc(run, ScanStatus.CANCELLED, utc_now())
            raise

        except Exception as exc:  # noqa: BLE001 - any scan error must be recorded
            logger.exception("Scan %s failed", run.id)
            run.status = ScanStatus.FAILED
            run.error = str(exc)
            run.log(f"Scan failed: {exc}")
            scan_doc = self._terminal_doc(run, ScanStatus.FAILED, utc_now(), str(exc))

        finally:
            if scan_doc is not None:
                run.result = scan_doc
                try:
                    await asyncio.to_thread(db.save_scan, scan_doc)
                except Exception:
                    logger.exception("Could not persist scan %s", run.id)
            self.active.pop(run.id, None)

    def _terminal_doc(
        self, run: ScanRun, status: ScanStatus, completed_at: str, error: Optional[str] = None
    ) -> Dict[str, Any]:
        return {
            "id": run.id,
            "subnet": run.subnet,
            "interface": run.interface or "auto",
            "started_at": run.started_at,
            "completed_at": completed_at,
            "status": status.value,
            "phase": run.phase.value,
            "progress": run.progress,
            "total_devices": 0,
            "cameras_found": 0,
            "high_risk_count": 0,
            "devices": [],
            "scan_engine": "pipeline",
            "source": self.source,
            "capabilities": list(run.capabilities),
            "logs": list(run.logs),
            "error": error,
        }
