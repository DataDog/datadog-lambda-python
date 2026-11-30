"""Resolve requirements.txt environment markers for the *target* Lambda runtime.

pip evaluates markers such as `python_version < "3.10"` against the Python
running pip, even with --python-version, so building a 3.8 layer from CI's
3.12 picks the 3.10+ pins. We evaluate the markers ourselves instead.
"""

from __future__ import annotations

from typing import Iterable, List

from packaging.requirements import Requirement


def marker_environment(python_version: str, arch: str) -> dict:
    return {
        "python_version": python_version,
        "python_full_version": python_version + ".0",
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
        "os_name": "posix",
        "sys_platform": "linux",
        "platform_system": "Linux",
        "platform_machine": "x86_64" if arch == "amd64" else "aarch64",
    }


def resolve(lines: Iterable[str], python_version: str, arch: str) -> List[str]:
    """Return the requirements that apply to the target, with markers removed."""
    env = marker_environment(python_version, arch)
    resolved = []
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        req = Requirement(line)
        if req.marker is not None and not req.marker.evaluate(env):
            continue
        req.marker = None
        resolved.append(str(req))
    return resolved
