"""Private per-trial logging for Phase 1 physical authentication experiments."""

from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any


class TrialLoggerError(Exception):
    """Raised when trial logging fails."""


class TrialLogger:
    """Write a complete, timestamped record of one authentication trial."""

    ALLOWED_FIELDS = {
        "capture_file",
        "capture_bytes",
        "message_type",
        "message_length",
        "counter_before",
        "counter_after",
        "device_state",
        "verifier_state",
        "error_type",
        "duration_ms",
        "result",
        "session_key_match",
        "device_authenticated_verifier",
        "verifier_authenticated_device",
        "bch_reconciliation",
        "credentials_synchronized",
        "pending_credentials_cleared",
    }

    def __init__(
        self,
        log_directory: str | Path,
        trial_id: int,
        capture_file: str,
    ) -> None:
        if type(trial_id) is not int or trial_id <= 0:
            raise ValueError("trial_id must be a positive integer")

        if not isinstance(capture_file, str) or not capture_file.strip():
            raise ValueError("capture_file must be a non-empty string")

        self._directory = Path(log_directory)
        self._trial_id = trial_id
        self._capture_file = capture_file
        self._start_time = perf_counter()
        self._stage_start: float | None = None
        self._closed = False

        self._directory.mkdir(parents=True, exist_ok=True)

        self._path = self._directory / f"trial_{trial_id:03d}.log"

        try:
            # Exclusive creation prevents overwriting an earlier trial log.
            self._file = self._path.open(
                "x",
                encoding="utf-8",
            )
        except FileExistsError as exc:
            raise TrialLoggerError(
                f"Log already exists for trial {trial_id}: {self._path}"
            ) from exc
        except OSError as exc:
            raise TrialLoggerError(
                f"Unable to create trial log: {self._path}"
            ) from exc

        self.record(
            "TRIAL_START",
            "STARTED",
            capture_file=capture_file,
        )

    @property
    def path(self) -> Path:
        """Return the path of this trial's log file."""

        return self._path

    def record(
        self,
        event: str,
        status: str,
        **fields: Any,
    ) -> None:
        """Write one timestamped event using approved metadata fields."""

        if self._closed:
            raise TrialLoggerError("Cannot write to a closed trial log")

        if not isinstance(event, str) or not event.strip():
            raise ValueError("event must be a non-empty string")

        if not isinstance(status, str) or not status.strip():
            raise ValueError("status must be a non-empty string")

        unknown_fields = set(fields) - self.ALLOWED_FIELDS

        if unknown_fields:
            raise ValueError(
                f"Unsupported log fields: {sorted(unknown_fields)}"
            )

        timestamp = datetime.now(timezone.utc).astimezone().isoformat()

        line = f"[{timestamp}] {event}: {status}"

        if fields:
            metadata = " | ".join(
                f"{key}={value}"
                for key, value in sorted(fields.items())
            )
            line += f" | {metadata}"

        try:
            self._file.write(line + "\n")
            self._file.flush()
        except OSError as exc:
            raise TrialLoggerError(
                f"Unable to write trial log: {self._path}"
            ) from exc

    def start_stage(self, stage: str) -> None:
        """Record the start of a timed protocol stage."""

        if self._stage_start is not None:
            raise TrialLoggerError(
                "Another timed stage is already running"
            )

        self._stage_start = perf_counter()
        self.record(f"{stage}_START", "STARTED")

    def finish_stage(
        self,
        stage: str,
        status: str,
        **fields: Any,
    ) -> float:
        """Record stage completion and return its duration in milliseconds."""

        if self._stage_start is None:
            raise TrialLoggerError("No timed stage is currently running")

        duration_ms = (perf_counter() - self._stage_start) * 1000
        self._stage_start = None

        self.record(
            f"{stage}_END",
            status,
            duration_ms=round(duration_ms, 3),
            **fields,
        )

        return duration_ms

    def finish_trial(
        self,
        result: str,
        **fields: Any,
    ) -> None:
        """Write the final result and close the trial log."""

        if self._closed:
            raise TrialLoggerError("Trial log is already closed")

        if self._stage_start is not None:
            raise TrialLoggerError(
                "Cannot finish trial while a timed stage is running"
            )

        if result not in {"SUCCESS", "FAILURE"}:
            raise ValueError("result must be SUCCESS or FAILURE")

        duration_ms = (perf_counter() - self._start_time) * 1000

        self.record(
            "TRIAL_END",
            result,
            duration_ms=round(duration_ms, 3),
            **fields,
        )

        self._file.close()
        self._closed = True

    def close(self) -> None:
        """Close the log without asserting trial success."""

        if not self._closed:
            self._file.close()
            self._closed = True