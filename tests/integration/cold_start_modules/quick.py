"""Slower to import than the default DD_MIN_COLD_START_DURATION (3 ms), but
faster than the cold-start function's (50 ms)."""

import time

time.sleep(0.01)
