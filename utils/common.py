"""
Common Utilities
=================
Small shared helpers used across the codebase. Centralizing these avoids the
same logic (e.g. byte formatting, subprocess boilerplate) being copy-pasted
and drifting out of sync between modules.
"""

import logging
import subprocess
from typing import Iterable, Optional

logger = logging.getLogger(__name__)

_UNITS = ("B", "KB", "MB", "GB", "TB", "PB")


def bytes_to_human(size_bytes: int) -> str:
    """Convert a byte count to a human-readable string (e.g. '1.50 GB')."""
    if not size_bytes:
        return "0 B"

    size = float(size_bytes)
    unit_index = 0
    while size >= 1024.0 and unit_index < len(_UNITS) - 1:
        size /= 1024.0
        unit_index += 1

    return f"{size:.2f} {_UNITS[unit_index]}"


def run_cmd(
    args: Iterable[str],
    timeout: float = 10,
    text: bool = True,
) -> Optional[subprocess.CompletedProcess]:
    """
    Run a subprocess with consistent error handling.

    Returns the CompletedProcess, or None if the command timed out, the
    executable was missing, or another OSError occurred. Callers no longer
    need to repeat the same try/except boilerplate around every
    subprocess.run() call.
    """
    args = list(args)
    try:
        return subprocess.run(args, capture_output=True, text=text, timeout=timeout)
    except subprocess.TimeoutExpired:
        logger.debug("Command timed out: %s", " ".join(args))
    except FileNotFoundError:
        logger.debug("Command not found: %s", args[0] if args else "")
    except OSError as e:
        logger.debug("Command failed: %s (%s)", " ".join(args), e)
    return None


def command_exists(name: str) -> bool:
    """Check whether an executable is available on PATH."""
    result = run_cmd(["which", name], timeout=5)
    return bool(result and result.returncode == 0)
