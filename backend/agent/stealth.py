"""Process hiding and stealth utilities for the CDF agent."""

import ctypes
import sys


def set_process_name(name: str) -> bool:
    """Set the Linux process name via prctl(PR_SET_NAME).

    Returns False on non-Linux or on error.
    """
    PR_SET_NAME = 15
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        result = libc.prctl(PR_SET_NAME, name.encode("utf-8")[:15], 0, 0, 0)
        return result == 0
    except (OSError, TypeError):
        return False


def set_argv(name: str) -> None:
    """Overwrite sys.argv[0] with a fake process name."""
    sys.argv[0] = name
