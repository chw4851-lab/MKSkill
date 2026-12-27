"""File journal shared with the standalone updater (copied by release.py)."""
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import time
import uuid


def require(condition, reason):
    if not condition:
        raise ValueError(str(reason))


def digest(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def linked(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def safe(base, rel):
    require(isinstance(rel, str) and not re.search(r'[\\:\x00-\x1f<>|"?*]', rel), rel)
    p = base
    require(not linked(base), base)
    for name in rel.split("/"):
        require(name and not name.endswith((" ", ".")) and not re.fullmatch(
            r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?", name), rel)
        p /= name
        require(not linked(p), f"link/reparse point: {p}")
    return p


def read(path):
    require(not linked(path), path)
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, path)
    return path.read_bytes()


def write(path, data, expected=...):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(".mk-" + uuid.uuid4().hex)
    try:
        if data is not None:
            with tmp.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        if expected is not ...:
            require(read(path) == expected, f"changed during operation: {path}")
        if data is None:
            path.unlink()
        elif expected is None and os.name == "nt":
            os.rename(tmp, path)
        elif expected is None:
            os.link(tmp, path)
            tmp.unlink()
        else:
            os.replace(tmp, path)
        require(read(path) == data, f"verify failed: {path}")
    finally:
        tmp.unlink(missing_ok=True)


@contextlib.contextmanager
def lock(path):
    require(not linked(path), path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as f:
        f.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def head(state):
    folder = safe(state, "transactions")
    active = []
    if folder.exists():
        for path in folder.iterdir():
            if path.suffix != ".json":
                continue
            tx = json.loads(read(path))
            if tx.get("rolled_back") or tx.get("state") == "rolled_back":
                continue
            require(tx.get("format") == 2 and tx["id"] == path.stem
                    and re.fullmatch(r"[0-9]+-[0-9a-f]{8}", path.stem),
                    "unknown/legacy transaction, inspect original backup")
            require(tx["state"] in ("committed", "in_progress", "rolling_back"), path)
            active.append(tx)
    active.sort(key=lambda t: int(t["id"].split("-")[0]))
    require(all(t["state"] == "committed" for t in active[:-1]), "ambiguous chain")
    return active[-1] if active else None


def ready(state):
    tx = head(state)
    require(not tx or tx["state"] == "committed", "unfinished transaction: rollback first")


def check_replaceable(path):
    require(path.stat().st_mode & stat.S_IWRITE, f"read only: {path}")
    if os.name == "nt":
        # A successful read does not imply FILE_SHARE_DELETE for replacement.
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel.CreateFileW
        create.restype = wintypes.HANDLE
        handle = create(str(path), 0x10000, 7, None, 3, 0, None)
        if handle == wintypes.HANDLE(-1).value:
            raise OSError(ctypes.get_last_error(), "occupied or denied", str(path))
        kernel.CloseHandle(wintypes.HANDLE(handle))


def preflight(root, state, changes):
    for folder in (root, state):
        while not folder.exists():
            folder = folder.parent
        size = sum(len(b or b"") for pair in changes.values() for b in pair)
        require(shutil.disk_usage(folder).free > size + 1024**2, f"insufficient space: {folder}")
    for path, (old, _) in changes.items():
        require(read(path) == old, f"local change: {path}")
        if old is not None:
            check_replaceable(path)


def commit(root, state, record, changes, identity, **metadata):
    ready(state)
    preflight(root, state, changes)
    current = head(state)
    stamp = max(time.time_ns(), int(current["id"].split("-")[0]) + 1 if current else 0)
    key = f"{stamp}-{uuid.uuid4().hex[:8]}"
    journal = safe(state, f"transactions/{key}.json")
    backup = safe(state, f"backups/{key}")
    backup.mkdir(parents=True)
    entries = []
    for path, (old, new) in changes.items():
        rel = "@record" if path == record else path.relative_to(root).as_posix()
        if old is not None:
            write(safe(backup, rel), old, None)
        entries.append([rel, digest(old), digest(new)])
    created_dirs = set()
    for path in changes:
        if path == record:
            continue
        for folder in path.parents:
            if folder == root or folder.exists():
                break
            created_dirs.add(folder.relative_to(root).as_posix())
    tx = dict(dirs=sorted(created_dirs, key=lambda s: (-s.count("/"), s)), format=2, id=key, identity=identity, entries=entries,
              state="in_progress", **metadata)
    write(journal, encode(tx), None)
    for path, (old, new) in changes.items():
        if path != record:
            safe(root, path.relative_to(root).as_posix())
        write(path, new, old)
    for path, (_, new) in changes.items():
        require(read(path) == new, path)
    tx["state"] = "committed"
    write(journal, encode(tx))
    return dict(tx_id=key, backup_dir=str(backup))


def rollback(root, state, record, identity, allowed, apply=False, key=None):
    tx = head(state)
    require(tx and tx["identity"] == identity, "no matching transaction")
    require(key is None or key == tx["id"], "only the chain head may be restored")
    key = tx["id"]
    journal = safe(state, f"transactions/{key}.json")
    backup = safe(state, f"backups/{key}")
    changes = {}
    require(tx["entries"][-1][0] == "@record", "missing record")
    for rel, before, after in tx["entries"]:
        require(rel == "@record" or allowed(rel, tx), rel)
        path = record if rel == "@record" else safe(root, rel)
        old = read(safe(backup, rel))
        require(digest(old) == before, f"damaged backup: {rel}")
        now = read(path)
        if tx["state"] != "committed" and digest(now) == before:
            continue
        require(digest(now) == after, f"modified since update: {rel}")
        changes[path] = now, old
    preflight(root, state, changes)
    if apply:
        tx["state"] = "rolling_back"
        write(journal, encode(tx))
        for path, (now, old) in changes.items():
            if path != record:
                safe(root, path.relative_to(root).as_posix())
            write(path, old, now)
        for rel, before, _ in tx["entries"]:
            path = record if rel == "@record" else safe(root, rel)
            require(digest(read(path)) == before, path)
        for rel in tx.get("dirs", []):
            require(any(p.startswith(rel + "/") for p, _, _ in tx["entries"]), rel)
            folder = safe(root, rel)
            if folder.is_dir() and not any(folder.iterdir()):
                folder.rmdir()
        tx["state"] = "rolled_back"
        write(journal, encode(tx))
    return dict(tx_id=key, restored=[str(p) for p in changes], dry_run=not apply)
