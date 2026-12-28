"""Slow to import, but listed in the cold-start function's
DD_COLD_START_TRACE_SKIP_LIB."""

import time

import cold_start_modules.skipped_child  # noqa: F401

time.sleep(0.1)
