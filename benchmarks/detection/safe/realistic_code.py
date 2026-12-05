"""Ordinary, correct code that a naive checker tends to flag."""
from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import functools
import logging
import re
from typing import Iterator, Optional

log = logging.getLogger(__name__)
_PATTERN = re.compile(r"\d+")
_CACHE: dict = {}


@dataclasses.dataclass
class Point:
    x: float = 0.0
    y: float = 0.0

    @property
    def norm(self) -> float:
        return (self.x ** 2 + self.y ** 2) ** 0.5

    def moved(self, dx: float, dy: float) -> "Point":
        return dataclasses.replace(self, x=self.x + dx, y=self.y + dy)


@functools.lru_cache(maxsize=32)
def fib(n: int) -> int:
    return n if n < 2 else fib(n - 1) + fib(n - 2)


def numbers_in(text: str) -> Iterator[int]:
    for match in _PATTERN.finditer(text):
        yield int(match.group())


def remember(key: str, value: object) -> None:
    global _CACHE
    _CACHE = {**_CACHE, key: value}


def first_or_none(items: list) -> Optional[object]:
    for item in items:
        return item
    return None


def safe_divide(a: float, b: float) -> float:
    try:
        return a / b
    except ZeroDivisionError:
        log.warning("division by zero")
        return 0.0
    finally:
        log.debug("divide called")


@contextlib.contextmanager
def opened(path: str):
    handle = open(path, encoding="utf-8")
    try:
        yield handle
    finally:
        handle.close()


async def fetch_all(tasks):
    results = await asyncio.gather(*tasks)
    return [r for r in results if r is not None]


def build_index(rows):
    index = {}
    for row in rows:
        index.setdefault(row["id"], []).append(row)
    return index


def clamp(value, low=0, high=10):
    return max(low, min(high, value))


def collect_pairs(a, b):
    return [(x, y) for x in a for y in b if x != y]


def describe(items, sep=", "):
    return sep.join(str(i) for i in items)


def retry(times):
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            last = None
            for _ in range(times):
                try:
                    return fn(*args, **kwargs)
                except OSError as exc:
                    last = exc
            raise last
        return wrapper
    return decorator
