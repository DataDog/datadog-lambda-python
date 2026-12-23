"""Lambda handler that returns the Datadog Extension's GET /info response.

Run by scripts/extension_info.Dockerfile in the Lambda emulator, with the real
extension installed. Standard library only."""

import json
import time
import urllib.request

INFO_URL = "http://127.0.0.1:8126/info"
STARTUP_TIMEOUT_S = 5


def handler(event, context):
    # The extension registers before the first invocation, but may not be
    # listening on 8126 yet.
    # Never send the loopback request through a proxy the builder sets.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + STARTUP_TIMEOUT_S
    while True:
        try:
            with opener.open(INFO_URL, timeout=2) as response:
                return json.load(response)
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)
