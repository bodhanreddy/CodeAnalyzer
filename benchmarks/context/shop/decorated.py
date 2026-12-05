import functools

CACHE_SIZE = 8


@functools.lru_cache(maxsize=CACHE_SIZE)
def fib(n):
    return n if n < 2 else fib(n - 1) + fib(n - 2)
