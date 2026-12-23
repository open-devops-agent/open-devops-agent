"""Filesystem storage — one file per key under a root directory; survives restarts."""
from __future__ import annotations

import json
import os
import tempfile
from typing import Any, List, Optional

from storage.base import StorageProvider

# Temporary files are named with this prefix; keys may not use it, so a temporary
# file is never mistaken for an object.
_TMP_PREFIX = ".tmp-"
_DIR_MODE = 0o700
_FILE_MODE = 0o600


class LocalStorage(StorageProvider):
    """Stores each key as a file under ``root``; the key's ``/`` segments are directories.

    Writes go to a temporary file in the target directory and are renamed into place, so a
    reader or a crash never sees a partial object. Files are ``0600`` and directories the
    backend creates ``0700``. Keys that would resolve outside ``root`` raise ``ValueError``.
    """

    def __init__(self, root: str = "./data"):
        _make_dirs(os.path.abspath(root))
        self.root = os.path.realpath(root)
        self._inside = os.path.join(self.root, "")  # every contained path starts with this

    def _path(self, key: str, *, prefix: bool = False) -> str:
        """The contained filesystem path of a key or, with ``prefix``, of a prefix's directory."""
        parts = key.split("/")
        # A prefix may be "" or end in "/"; every other segment must be named.
        named = parts[:-1] if prefix and not parts[-1] else parts
        if (
            (not key and not prefix)
            or "\x00" in key
            or any(p in ("", ".", "..") or p.startswith(_TMP_PREFIX) for p in named)
        ):
            raise ValueError(f"Invalid storage key: {key!r}")
        path = os.path.realpath(os.path.join(self.root, *(parts[:-1] if prefix else parts)))
        if not path.startswith(self._inside) and not (prefix and path == self.root):
            raise ValueError(f"Storage key escapes the storage root: {key!r}")
        return path

    def _write_temp(self, path: str, data: bytes) -> str:
        """Write data to a new, synced 0600 temporary file next to path and return its name."""
        directory = os.path.dirname(path)
        _make_dirs(directory)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=_TMP_PREFIX)
        try:
            with os.fdopen(fd, "wb") as handle:
                os.chmod(tmp, _FILE_MODE)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            _remove(tmp)
            raise
        return tmp

    def put_bytes(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        path = self._path(key)
        tmp = self._write_temp(path, data)
        try:
            os.replace(tmp, path)
        except BaseException:
            _remove(tmp)
            raise
        _sync_dir(os.path.dirname(path))
        return key

    def put_json(self, key: str, data: Any) -> str:
        payload = json.dumps(data, indent=2, default=str).encode("utf-8")
        return self.put_bytes(key, payload, "application/json")

    def put_json_if_absent(self, key: str, data: Any) -> bool:
        path = self._path(key)
        payload = json.dumps(data, indent=2, default=str).encode("utf-8")
        tmp = self._write_temp(path, payload)
        try:
            # link() publishes the complete file and fails if the key exists: an atomic create.
            os.link(tmp, path)
        except FileExistsError:
            return False
        finally:
            _remove(tmp)
        _sync_dir(os.path.dirname(path))
        return True

    def consume_json_if_equal(self, key: str, expected: Any) -> bool:
        """Remove the JSON object at key if it equals expected; True for the one caller that did.

        The object is compared first, so a caller expecting something else never moves it. A
        matching caller claims it by renaming it to a private name, which exactly one caller
        (in any process) can do, then checks that the claimed file is still the expected one;
        if another object replaced it in between, that object is put back and False returned.
        """
        path = self._path(key)
        if not _json_equals(path, expected):
            return False
        directory = os.path.dirname(path)
        fd, claimed = tempfile.mkstemp(dir=directory, prefix=_TMP_PREFIX)
        os.close(fd)
        try:
            try:
                os.replace(path, claimed)
            except FileNotFoundError:
                return False  # another caller consumed or deleted it first
            if _json_equals(claimed, expected):
                return True
            try:
                os.link(claimed, path)
            except FileExistsError:
                pass  # a newer object is already at the key; it supersedes the claimed one
            return False
        finally:
            _remove(claimed)
            _sync_dir(directory)

    def get_bytes(self, key: str) -> Optional[bytes]:
        path = self._path(key)
        try:
            with open(path, "rb") as handle:
                return handle.read()
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
            return None

    def get_json(self, key: str) -> Optional[Any]:
        raw = self.get_bytes(key)
        if raw is None:
            return None
        return json.loads(raw.decode("utf-8"))

    def list_keys(self, prefix: str) -> List[str]:
        base = self._path(prefix, prefix=True)
        base_key = prefix.rpartition("/")[0]
        keys: List[str] = []
        for dirpath, _dirnames, filenames in os.walk(base):
            for name in filenames:
                path = os.path.join(dirpath, name)
                if name.startswith(_TMP_PREFIX) or not self._is_object(path):
                    continue
                relative = os.path.relpath(path, base).replace(os.sep, "/")
                key = f"{base_key}/{relative}" if base_key else relative
                if key.startswith(prefix):
                    keys.append(key)
        return sorted(keys)

    def delete(self, key: str) -> bool:
        path = self._path(key)
        if not os.path.isfile(path):
            return False
        try:
            os.unlink(path)
            return True
        except FileNotFoundError:
            return False

    def exists(self, key: str) -> bool:
        return os.path.isfile(self._path(key))

    def _is_object(self, path: str) -> bool:
        """Whether a listed file is a regular file that resolves inside the root."""
        real = os.path.realpath(path)
        return real.startswith(self._inside) and os.path.isfile(real)


def _make_dirs(path: str) -> None:
    """Create path and any missing parents with mode 0700, whatever the umask."""
    if os.path.isdir(path):
        return
    parent = os.path.dirname(path)
    if parent != path:
        _make_dirs(parent)
    try:
        os.mkdir(path, _DIR_MODE)
    except FileExistsError:
        if not os.path.isdir(path):
            raise
        return
    os.chmod(path, _DIR_MODE)


def _json_equals(path: str, expected: Any) -> bool:
    """Whether the file at path holds JSON equal to expected (False if missing or not JSON)."""
    try:
        with open(path, "rb") as handle:
            return json.loads(handle.read().decode("utf-8")) == expected
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError, ValueError):
        return False


def _sync_dir(path: str) -> None:
    """Best effort: persist a rename or link in path; skipped where directories cannot be opened."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _remove(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
