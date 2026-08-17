"""
Job Manager Module
==================
Manages multiple concurrent imaging jobs.
Each job runs in its own thread with independent progress tracking.
"""

import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Dict, List, Optional, Callable

from utils.events import Event
from core.imaging_engine import DDImager, E01Imager, ImagingConfig, ImagingProgress

logger = logging.getLogger(__name__)


class JobStatus(Enum):
    PENDING = "Pending"
    RUNNING = "Running"
    COMPLETED = "Completed"
    FAILED = "Failed"
    CANCELLED = "Cancelled"


@dataclass
class ImagingJob:
    """Represents a single imaging job."""
    job_id: str
    config: ImagingConfig
    status: JobStatus = JobStatus.PENDING
    progress: ImagingProgress = field(default_factory=ImagingProgress)
    thread: Optional[threading.Thread] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    log_messages: List[str] = field(default_factory=list)
    command_used: str = ""

    @property
    def is_active(self) -> bool:
        return self.status in (JobStatus.PENDING, JobStatus.RUNNING)

    @property
    def duration_seconds(self) -> float:
        if self.start_time and self.end_time:
            return (self.end_time - self.start_time).total_seconds()
        elif self.start_time:
            return (datetime.now() - self.start_time).total_seconds()
        return 0.0


class JobManager:
    """Manages concurrent imaging jobs for the web-only runtime."""

    def __init__(self):
        self.job_started = Event()      # job_id
        self.job_progress = Event()     # job_id, ImagingProgress
        self.job_log = Event()          # job_id, message
        self.job_finished = Event()     # job_id
        self.job_list_changed = Event() # list mutations/status transitions
        self._jobs: Dict[str, ImagingJob] = {}
        self._lock = threading.Lock()
        self._next_id = 1

    def create_job(self, config: ImagingConfig, command_used: str = "") -> str:
        """Create a new imaging job and return its ID."""
        job_id = f"JOB-{self._next_id:04d}"
        self._next_id += 1

        job = ImagingJob(
            job_id=job_id,
            config=config,
            command_used=command_used
        )

        with self._lock:
            self._jobs[job_id] = job

        self.job_list_changed.emit()
        logger.info(f"Created job {job_id}: {config.source_device} -> {config.destination_path}")
        return job_id

    def start_job(self, job_id: str) -> bool:
        """Start a pending job."""
        job = self._get_job(job_id)
        if not job or job.status != JobStatus.PENDING:
            return False

        job.start_time = datetime.now()
        job.status = JobStatus.RUNNING
        job.progress.status = "running"

        # Create appropriate imager
        if job.config.image_format.name == "DD":
            imager = DDImager(job.config)
        else:
            imager = E01Imager(job.config)

        # Standard-library events execute callbacks in the worker thread.
        # This is sufficient for the Flask/SSE web runtime and needs no
        # additional event loop.
        imager.progress_updated.connect(lambda p: self._on_progress(job_id, p))
        imager.log_message.connect(lambda m: self._on_log(job_id, m))
        imager.finished.connect(lambda: self._on_finished(job_id, imager))

        job.thread = imager

        self.job_started.emit(job_id)
        self.job_list_changed.emit()

        imager.start()
        logger.info(f"Started job {job_id}")
        return True

    def cancel_job(self, job_id: str) -> bool:
        """Cancel a running job."""
        job = self._get_job(job_id)
        if not job or job.status != JobStatus.RUNNING:
            return False

        if job.thread and hasattr(job.thread, 'cancel'):
            job.thread.cancel()
            logger.info(f"Cancellation requested for job {job_id}")
            return True
        return False

    def remove_job(self, job_id: str) -> bool:
        """Remove a completed/cancelled/failed job from the list."""
        job = self._get_job(job_id)
        if not job or job.is_active:
            return False

        with self._lock:
            del self._jobs[job_id]

        self.job_list_changed.emit()
        logger.info(f"Removed job {job_id}")
        return True

    def get_job(self, job_id: str) -> Optional[ImagingJob]:
        """Get a job by ID."""
        return self._get_job(job_id)

    def get_all_jobs(self) -> List[ImagingJob]:
        """Get all jobs sorted by creation time."""
        with self._lock:
            return list(self._jobs.values())

    def get_active_jobs(self) -> List[ImagingJob]:
        """Get all active (running/pending) jobs."""
        return [j for j in self.get_all_jobs() if j.is_active]

    def _get_job(self, job_id: str) -> Optional[ImagingJob]:
        with self._lock:
            return self._jobs.get(job_id)

    def _on_progress(self, job_id: str, progress: ImagingProgress):
        job = self._get_job(job_id)
        if job:
            job.progress = progress
            self.job_progress.emit(job_id, progress)

    def _on_log(self, job_id: str, message: str):
        job = self._get_job(job_id)
        if not job:
            return

        # A process may emit multiple lines in a single signal. Store and
        # broadcast each line separately so every visual entry begins with its
        # own timestamp and the web client can append it without reformatting.
        lines = str(message).splitlines() or ['']
        for line in lines:
            timestamp = datetime.now().strftime("%H:%M:%S")
            formatted_line = f"[{timestamp}] {line}"
            job.log_messages.append(formatted_line)
            self.job_log.emit(job_id, formatted_line)

    def _on_finished(self, job_id: str, imager):
        job = self._get_job(job_id)
        if not job:
            return

        job.end_time = datetime.now()

        if imager._progress.is_complete:
            job.status = JobStatus.COMPLETED
            logger.info(f"Job {job_id} completed successfully")
        elif imager._progress.is_error:
            job.status = JobStatus.FAILED
            logger.error(f"Job {job_id} failed: {imager._progress.error_message}")
        elif imager._progress.is_cancelled:
            job.status = JobStatus.CANCELLED
            logger.warning(f"Job {job_id} cancelled")

        self.job_finished.emit(job_id)
        self.job_list_changed.emit()
