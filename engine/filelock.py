"""One exclusive-file-lock + atomic-write pair, for the writers several lanes share.

The toolkit runs six lanes at once, so every file more than one of them may write is a
race: a lost update on a shared manifest, a half-written lead a sibling reads, or two
appends interleaving mid-line. `engine/pacing.py` and `engine/memory.py` each grew their
own flock for exactly this; the request-economy modules (coverage, variants,
passive_authz, param_discovery, js_recon) get it from here instead of a third copy.

No lock available (a filesystem without flock) is not a refusal: the write still happens,
because losing the lane's observation is worse than a rare interleave.
"""
from __future__ import annotations

import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


@contextmanager
def exclusive(target: Path, suffix: str = ".lock") -> Iterator[None]:
    """Hold an exclusive lock for `target` while the body runs."""
    lock = None
    try:
        import fcntl  # noqa: PLC0415 - posix only, and optional
        target.parent.mkdir(parents=True, exist_ok=True)
        lock = open(str(target) + suffix, "a")
        fcntl.flock(lock, fcntl.LOCK_EX)
    except Exception:  # noqa: BLE001 - no lock is still a write
        lock = None
    try:
        yield
    finally:
        if lock is not None:
            try:
                import fcntl  # noqa: PLC0415

                fcntl.flock(lock, fcntl.LOCK_UN)
            except Exception:  # noqa: BLE001
                pass
            lock.close()


def append_line(path: Path, line: str) -> None:
    """Append one line under the lock, flushed to disk before the lock is dropped."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with exclusive(path):
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line if line.endswith("\n") else line + "\n")
            fh.flush()
            os.fsync(fh.fileno())


def write_atomic(path: Path, text: str, encoding: str = "utf-8") -> None:
    """Write `text` so a concurrent reader sees either the old file or the whole new one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(text, encoding=encoding)
    os.replace(tmp, path)


def update_json(path: Path, mutate, default=None) -> dict:
    """Read-modify-write a shared JSON file under the lock, so no update is lost.

    `mutate(doc) -> doc` is called with the file's CURRENT contents (or `default`), and
    whatever it returns is written back atomically.
    """
    with exclusive(path):
        doc = default if default is not None else {}
        if path.is_file():
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                doc = default if default is not None else {}
        doc = mutate(doc)
        write_atomic(path, json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        return doc
