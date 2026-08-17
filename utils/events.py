"""Small thread-safe callback event primitive for the web-only runtime."""

import logging
import threading
from typing import Callable, List

logger = logging.getLogger(__name__)


class Event:
    """Dispatch callbacks synchronously to subscribers in the caller thread."""

    def __init__(self) -> None:
        self._callbacks: List[Callable] = []
        self._lock = threading.Lock()

    def connect(self, callback: Callable) -> None:
        """Subscribe a callback once; duplicate registrations are ignored."""
        with self._lock:
            if callback not in self._callbacks:
                self._callbacks.append(callback)

    def disconnect(self, callback: Callable) -> None:
        """Remove a previously registered callback if present."""
        with self._lock:
            if callback in self._callbacks:
                self._callbacks.remove(callback)

    def emit(self, *args, **kwargs) -> None:
        """Invoke a stable callback snapshot without holding the subscription lock."""
        with self._lock:
            callbacks = list(self._callbacks)
        for callback in callbacks:
            try:
                callback(*args, **kwargs)
            except Exception:
                logger.exception("Unhandled event callback error")
