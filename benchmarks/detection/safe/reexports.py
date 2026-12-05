"""Re-export and suppression idioms that must not be flagged as unused imports."""
import hashlib
import os as os  # explicit re-export
from json import dumps as dumps  # explicit re-export
import sys  # noqa: F401
import re  # noqa: F401, E501


def etag(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
