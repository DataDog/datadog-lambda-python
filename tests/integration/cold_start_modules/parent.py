"""Slow to import, and imports the modules whose spans should nest under its own
or be left out."""

import time

import cold_start_modules.child  # noqa: F401
import cold_start_modules.quick  # noqa: F401
import cold_start_modules.skipped  # noqa: F401

time.sleep(0.1)
