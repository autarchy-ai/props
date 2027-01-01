"""Read bounded regular files and unambiguous JSON."""

from __future__ import annotations

import json
import math
import os
import stat
from pathlib import Path
from typing import Any


def read_regular(path: Path, max_bytes: int) -> bytes:
    """Bound the opened regular file and refuse links throughout its path."""
    if path.absolute() != path.resolve():
        raise ValueError("file_link")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            raise ValueError("file_size_or_type")
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("file_size")
    return data


def read_json(path: Path, *, max_bytes: int = 16 * 1024 * 1024) -> Any:
    """Read one bounded regular JSON file without ambiguous keys or special numbers."""
    return parse_json(read_regular(path, max_bytes))


def parse_json(data: bytes | str) -> Any:
    """Decode an already bounded snapshot, including JSON embedded in a declaration."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("file_duplicate_key")
            result[key] = value
        return result

    def constant(_: str) -> Any:
        raise ValueError("file_nonfinite_number")

    try:
        value = json.loads(data, object_pairs_hook=pairs, parse_constant=constant)
    except (RecursionError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("file_json") from error
    _check_complexity(value)
    return value


def _check_complexity(value: Any) -> None:
    pending = [(value, 0)]
    nodes = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if depth > 64 or nodes > 100_000:
            raise ValueError("file_complexity")
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("file_nonfinite_number")
        if isinstance(item, (list, dict)):
            if len(item) > 10_000:
                raise ValueError("file_collection")
            pending.extend(
                (child, depth + 1) for child in (item.values() if isinstance(item, dict) else item)
            )
