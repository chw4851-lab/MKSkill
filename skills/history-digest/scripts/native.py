"""Opt-in local history binding. Only writes a confirmed external profile."""
import json
from pathlib import Path
import stat

import mk_tx as tx

POLICIES = ("AGENTS.md", "工作规则/通用规则/记录与文件规范.md")
BLOCKED = "native identity or policy mismatch"


def local(path):
    tx.require(path.is_absolute() and not path.drive.startswith("\\\\")
               and ".." not in path.parts and path.name, BLOCKED)
    tx.safe(Path(path.anchor), "/".join(path.parts[1:]))
    tx.require(path == path.resolve(strict=True), BLOCKED)
    return path


def identity(root):
    info = local(root).stat()
    tx.require(info.st_ino and stat.S_ISDIR(info.st_mode), BLOCKED)
    return dict(scope="history-digest/native-v2", root=str(root),
                device=str(info.st_dev), inode=str(info.st_ino))


def profile(root, personal, anchor, extra):
    banned = {".git", ".agents", ".claude", ".codex", ".gemini", ".orca", "node_modules",
              "windows", "system32", "program files", "program files (x86)", "programdata",
              "etc", "usr", "bin", "sbin", "library", "system"}
    tx.require(root != Path.home() and not banned.intersection(x.lower() for x in root.parts), BLOCKED)
    entries = {x.name.lower() for x in root.iterdir()}
    code = {"package.json", "pyproject.toml", "cargo.toml", "go.mod", "pom.xml", "build.gradle",
            "build.gradle.kts", "makefile", "cmakelists.txt", "composer.json", "gemfile"}
    tx.require(not (banned | code).intersection(entries)
               and not any(n.endswith((".csproj", ".sln")) for n in entries), BLOCKED)

    def note_path(name):
        tx.require(isinstance(name, str) and name.lower().endswith(".md")
                   and not any(part.startswith(".") for part in name.split("/"))
                   and name.casefold() != "经历库/历史依据.md".casefold(), BLOCKED)
        return tx.safe(root, name)

    tx.require(isinstance(extra, list) and len(extra) <= 32, BLOCKED)
    marker = note_path(anchor)
    tx.require(marker.is_file(), BLOCKED)
    result = identity(root)
    # Any managed footprint disqualifies this opt-in, even with a broken manifest.
    for rel in (".workspace/manifest.json", ".workspace/baselines", ".workspace/transactions",
                ".workspace/backups"):
        try:
            tx.safe(root, rel).lstat()
        except FileNotFoundError:
            continue
        raise ValueError("managed footprint")
    result["sha256"] = {}
    result.update(anchor=anchor, policies=extra)
    for rel in sorted(set((*POLICIES, personal, "CLAUDE.md", anchor, *extra))):
        raw = tx.read(note_path(rel))
        if raw is None and rel != anchor and rel not in extra:
            result["sha256"][rel] = None
            continue
        tx.require(raw and raw.decode("utf-8-sig").strip(), BLOCKED)
        result["sha256"][rel] = tx.digest(raw)
    return result


def unique(pairs):
    result = dict(pairs)
    tx.require(len(result) == len(pairs), BLOCKED)
    return result


def verify(root, personal, config):
    key = identity(root)
    path = local(Path(config))
    tx.require(not path.is_relative_to(root), BLOCKED)
    data = json.loads(tx.read(path), object_pairs_hook=unique)
    tx.require(isinstance(data, dict) and all(data.get(k) == v for k, v in key.items()), BLOCKED)
    tx.require(data == profile(root, personal, data["anchor"], data["policies"]), BLOCKED)
    # Policy changes require explicit re-pinning and a fresh preview, never a new chain.
    return "native-" + tx.digest(tx.encode(key)), tx.encode(data)


def check_state(root, note):
    for rel in (".workspace", ".workspace/history", ".workspace/history/transactions",
                ".workspace/history/backups", note.split("/")[0]):
        try:
            info = tx.safe(root, rel).lstat()
        except FileNotFoundError:
            continue
        tx.require(stat.S_ISDIR(info.st_mode), BLOCKED)
    state = tx.safe(root, ".workspace/history")
    if not state.exists():
        tx.require(not tx.safe(root, note).exists(), BLOCKED)
    else:
        tx.require(all(p.name in {"transactions", "backups", "progress.json"} and not tx.linked(p)
                       for p in state.iterdir()), BLOCKED)
        if not (state / "progress.json").exists() and not tx.head(state):
            tx.require(not tx.safe(root, note).exists(), BLOCKED)
    lock = tx.safe(root, ".workspace/history/transactions/write.lock")
    try:
        info = lock.lstat()
    except FileNotFoundError:
        return
    tx.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, BLOCKED)


def preview(root, personal, anchor, extra, dest, approved, token):
    path = Path(dest)
    local(path.parent)
    tx.require(not path.is_relative_to(root) and path.suffix == ".json", BLOCKED)
    tx.safe(path.parent, path.name)
    tx.require(not path.exists(), "config exists")
    data = profile(root, personal, anchor, extra)
    state = tx.safe(root, ".workspace/history")
    if state.exists():
        journal = tx.safe(state, "transactions")
        tx.require(journal.is_dir() and any(journal.glob("*.json")), BLOCKED)
        key = "native-" + tx.digest(tx.encode(identity(root)))
        for item in journal.glob("*.json"):
            tx.require(json.loads(tx.read(item))["identity"] == key, BLOCKED)
    plan = dict(identity=data, config=str(path), writes=["经历库/历史依据.md", ".workspace/history/"],
                existing_notes="preserve", managed=False)
    plan["token"] = tx.digest(tx.encode(plan))
    if approved or token is not None:
        tx.require(approved and token == plan["token"], BLOCKED)
        tx.write(path, tx.encode(data), None)
        verify(root, personal, path)
        plan["bound"] = True
    return plan
