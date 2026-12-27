"""Preview first. An explicit confirm token binds the package and each vault."""
import argparse
import contextlib
import json
import http.client
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import channel
from mk_tx import (commit, digest, encode, head, linked, lock, preflight, read,
                   ready, require, rollback, safe, write)

ASSETS = HERE.parent / "assets"
HISTORY = json.loads(read(ASSETS / "history.json"))
LOCAL = json.loads(read(ASSETS / "release.json"))
ERRORS = (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError, RuntimeError,
          subprocess.SubprocessError, zipfile.BadZipFile, SystemExit)


def copy_runner(dest):
    for rel in ("assets/history.json", "assets/release.json", "scripts/channel.py",
                "scripts/mk_tx.py", "scripts/update.py"):
        data = read(safe(HERE.parent, rel))
        require(data, rel)
        target = safe(dest, rel)
        if not target.exists():
            write(target, data, None)
        require(read(target) == data, rel)


def inventory(root, names):
    files = {}
    for name in names:
        path = safe(root, name)
        if not path.exists():
            continue
        require(path.is_dir(), path)
        pending = [path]
        while pending:
            for f in pending.pop().iterdir():
                require(not linked(f), f)
                if f.is_dir():
                    pending.append(f)
                else:
                    files[f.relative_to(root).as_posix()] = read(f)
    return files


def hashes(files):
    return {k: digest(v.replace(b"\r\n", b"\n")) for k, v in files.items()}


def package(root, state, info, payload, legacy, keep_local=False):
    ready(state)
    record = safe(state, "installation.json")
    raw = read(record)
    old = json.loads(raw) if raw else None
    names = set(info["managed_skills"])
    if old:
        require(old["root"] == str(root) and not legacy, "installation target changed")
        names.update(old["selected"])
    elif legacy:
        names.update(p.split("/")[0] for p in HISTORY[legacy])
    require(all(n in set(info["managed_skills"]) | set(LOCAL["managed_skills"]) for n in names),
            "unknown ownership")
    ledger = json.loads(read(safe(root, ".managed-skills-ledger.json")) or b"{}")
    for name, entry in ledger.get("skills", {}).items():
        if name in names:
            require(entry.get("owner") == channel.REPOSITORY.lower(), f"owner mismatch: {name}")
    actual = inventory(root, names)
    present = {p.split("/")[0] for p in actual}
    if old:
        start, selected, full = old["version"], set(old["selected"]), old["full"]
        expected = old["files"]
        require(channel.version(info["version"]) >= channel.version(start), "downgrade denied")
        require(info["version"] != start or hashes({p: b for p, b in payload.items()
                if p.split("/")[0] in selected}) == expected, "version reused")
    elif legacy:
        start = legacy
        baseline = HISTORY[legacy]
        known = {p.split("/")[0] for p in baseline}
        selected = present & known
        require(selected, "no matching historical installation")
        full = selected == known
        expected = {p: h for p, h in baseline.items() if p.split("/")[0] in selected}
    else:
        start, selected, full, expected = None, set(), True, {}
    seen = hashes(actual)
    mismatch = sorted(p for p in set(seen) | set(expected) if seen.get(p) != expected.get(p))
    protected = {}
    if keep_local:
        # Only unchanged upstream text retains a local edit. Never run local modified code.
        target = hashes(payload)
        for rel in mismatch:
            require(rel in expected and rel in seen and rel.endswith(".md")
                    and target.get(rel) == expected[rel], "conflict or unknown file: " + rel)
            protected[rel] = digest(actual[rel])
    else:
        require(not mismatch, f"unknown, modified or missing files: {mismatch}")
    for name in names - selected:
        require(not safe(root, name).exists(), f"unmanaged directory: {name}")
    selected = set(info["managed_skills"]) if full else selected & set(info["managed_skills"])
    desired = {p: b for p, b in payload.items() if p.split("/")[0] in selected}
    changes = {}
    counts = dict(added=0, removed=0, updated=0, kept=0)
    for rel in sorted(set(actual) | set(desired)):
        before, after = actual.get(rel), desired.get(rel)
        if rel in protected or before is not None and after is not None and before.replace(b"\r\n", b"\n") == after:
            counts["kept"] += 1
            continue
        counts["added" if before is None else "removed" if after is None else "updated"] += 1
        changes[safe(root, rel)] = before, after
    new = dict(root=str(root), version=info["version"], compatible=info["compatible"],
               full=full, selected=sorted(selected), files=hashes(desired))
    if raw != encode(new):
        changes[record] = raw, encode(new)
    preflight(root, state, changes)
    result = dict(root=str(root), previous=start, version=info["version"], full=full,
                  selected=sorted(selected), kept_local=protected, counts=counts, changed=bool(changes),
                  previous_record=digest(raw), fingerprint=digest(encode(new)))
    return result, changes


def targets(args):
    if args.vault:
        paths = [Path(p).expanduser().absolute() for p in args.vault]
        return list(dict.fromkeys(paths))
    cwd = Path.cwd().resolve()
    return [cwd] if (cwd / ".workspace").exists() else []


def inspect(path):
    result = dict(vault=str(path))
    try:
        require(path == path.resolve() and not linked(path), "use verified real vault paths")
        if not path.is_dir():
            return dict(result, blocked="offline")
        raw = read(safe(path, ".workspace/manifest.json"))
        if not raw:
            return dict(result, blocked="unmanaged")
        data = json.loads(raw)
        require(data["schema_version"] == 1 and data["vault_id"], "invalid manifest")
        result.update(vault_id=data["vault_id"], template=data["template_version"],
                      fingerprint=digest(raw))
    except ERRORS as error:
        result["blocked"] = str(error)
    return result


def vaults(paths, template, ops, compatible):
    results = [inspect(p) for p in paths]
    ids = [r.get("vault_id") for r in results]
    for p, item in zip(paths, results):
        if item.get("vault_id") and ids.count(item["vault_id"]) > 1:
            item["blocked"] = "duplicate vault_id"
        elif item.get("template") and item["template"] not in compatible:
            item["blocked"] = "incompatible"
        elif ops and item.get("blocked") in (None, "unmanaged"):
            try:
                item.update(ops.upgrade(p, template))
            except ERRORS as error:
                item["blocked"] = str(error)
        elif not ops:
            item.setdefault("blocked", "vault-maintain not selected")
    return results


def restore(args, root, state, paths):
    tx = head(state)
    require(tx, "nothing to restore")
    previous = tx["previous_compatible"]
    for p in paths:
        data = inspect(p)
        require(data.get("template") in previous or data.get("blocked") == "unmanaged", "unverified/incompatible vault")
    names = set(LOCAL["managed_skills"])
    return rollback(root, state, safe(state, "installation.json"), str(root),
                    lambda rel, t: "/" in rel and rel.split("/")[0] in names,
                    bool(args.confirm), args.confirm)


def prior_compatibility(old, legacy):
    if old:
        return old["compatible"]
    if legacy == "0.6.2":
        # Pinned compatibility of the frozen archive, never the target release's list.
        return ["0.2.1", "0.3.0", "0.4.0", "0.5.0", "0.5.1", "0.6.0", "0.6.1", "0.6.2"]
    return ["0.2.1"] if legacy == "14483d2" else []


def current(root, state):
    meta = json.loads(read(safe(root, "mk/assets/release.json")) or b"{}")
    template = json.loads(read(safe(root, "vault-maintain/assets/vault-template/template-meta.json")) or b"{}")
    record = json.loads(read(safe(state, "installation.json")) or b"{}")
    if record:
        require(record["root"] == str(root), "installation target changed")
        if "mk" in record["selected"]:
            require(record["version"] == meta.get("version"), "installation mismatch")
    return dict(version=record.get("version", meta.get("version")), template=template.get("template_version"))


def installed(args, root, state):
    raw = read(safe(state, "installation.json"))
    if raw:
        record = json.loads(raw)
        require(record["root"] == str(root) and not args.legacy, "installation target changed")
        return record
    if args.legacy:
        require(any(read(safe(root, k)) for k in HISTORY[args.legacy] if k.endswith("/SKILL.md")),
                "no historical installation")
        return dict(version={"14483d2": "0.2.0", "964391c": "0.0.0"}.get(args.legacy, args.legacy))
    actual = current(root, state)
    return actual if actual["version"] else LOCAL


def load(args, root, state):
    if args.bundle:
        archive = Path(args.bundle)
        index = channel.verify(archive.with_name("UPDATE.json").read_bytes(),
                               archive.with_name("UPDATE.json.sig").read_bytes())
        require(not args.sha256 or args.sha256 == index["sha256"], "pin mismatch")
    else:
        require(not args.sha256, "pin requires a bundle")
        index = channel.latest()
    goal, start = channel.version(index["version"]), channel.version(LOCAL["version"])
    require(goal >= start and goal >= channel.version(installed(args, root, state)["version"]),
            "downgrade denied")
    require(goal[0] == start[0] and index["min_updater"] <= 1, "manual version transition required")
    raw = archive.read_bytes() if args.bundle else channel.get(
        f"{index['tag']}/{channel.REPOSITORY}-{index['tag']}.zip", channel.MAX)
    return channel.unpack(raw, index["sha256"], index)


def run_update(args, root, state, paths):
    with tempfile.TemporaryDirectory() as folder:
        stage = Path(folder)
        if args.action == "catchup":
            ready(state)
            record = json.loads(read(safe(state, "installation.json")))
            require(record["root"] == str(root) and record["version"] == LOCAL["version"],
                    "installation mismatch")
            info = LOCAL
            selected = record["selected"]
            require("vault-maintain" in selected, "missing vault-maintain")
            data = inventory(root, ["vault-maintain"])
            require(hashes(data) == {p: h for p, h in record["files"].items()
                                    if p.startswith("vault-maintain/")}, "modified template or tool")
            pkg, changes = dict(changed=False, version=info["version"], selected=selected), {}
        else:
            info, data = args.verified
            pkg, changes = package(root, state, info, data, args.legacy, args.keep_local)
        ops = None
        template = stage / "vault-maintain/assets/vault-template"
        if "vault-maintain" in pkg["selected"]:
            for rel, raw in data.items():
                if rel.startswith("vault-maintain/"):
                    write(safe(stage, rel), raw, None)
            sys.path.insert(0, str(stage / "vault-maintain/scripts"))
            import vault_ops as ops
            require(ops.load_and_validate_template_meta(template)["template_version"] ==
                    info["template_version"], "template mismatch")
        rows = vaults(paths, template, ops, info["compatible"])
        result = dict(package=pkg, template=info["template_version"], vaults=rows,
                      package_only=args.package_only, reload="unverified")
        if any(r.get("template") and r["template"] not in info["compatible"] for r in rows):
            result["blocked"] = "incompatible active vault"
            return result
        result["confirm"] = digest(encode(result))
        if not args.confirm:
            return result
        require(args.confirm == result["confirm"], "preview expired, review again")
        if changes:
            root.mkdir(parents=True, exist_ok=True)
            record = safe(state, "installation.json")
            old = json.loads(read(record) or b"{}")
            rescue = safe(state, "backups/rescue-" + result["confirm"][:16])
            copy_runner(rescue)
            require(package(root, state, info, data, args.legacy, args.keep_local) == (pkg, changes),
                    "package changed after preview")
            pkg["recovery"] = str(rescue / "scripts/update.py")
            pkg.update(commit(root, state, record, changes, str(root),
                              previous_compatible=prior_compatibility(old, args.legacy)))
        if not args.package_only:
            for path, item in zip(paths, rows):
                if item.get("changed") and not item.get("blocked"):
                    try:
                        item.update(ops.upgrade(path, template, item["expect"]))
                        item["actual"] = inspect(path)["template"]
                        require(item["actual"] == item["to_version"], "verify vault version")
                    except ERRORS as error:
                        item["blocked"] = str(error)
        result["applied"] = True
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["auto", "check", "status", "prefer", "update", "catchup", "rollback"])
    parser.add_argument("--root", default=str(HERE.parents[1]))
    parser.add_argument("--state", default=str(Path.home() / ("." + channel.REPOSITORY.lower())))
    parser.add_argument("--vault", action="append")
    parser.add_argument("--package-only", action="store_true")
    parser.add_argument("--keep-local", action="store_true")
    parser.add_argument("--legacy", choices=HISTORY)
    parser.add_argument("--bundle")
    parser.add_argument("--sha256")
    parser.add_argument("--confirm")
    parser.add_argument("--preference", choices=["on", "off", "skip", "later"])
    parser.add_argument("--version")
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    state = Path(args.state).expanduser().absolute()
    require(state.resolve() == state and not linked(state), "linked state")
    require(not (root == state or root in state.parents or state in root.parents), "overlapping paths")
    paths = targets(args)
    if args.action == "status":
        actual = current(root, state)
        rows = [inspect(p) for p in paths]
        for item in rows:
            if "template" in item and actual["template"]:
                item["catchup"] = item["template"] != actual["template"]
        return dict(**actual, vaults=rows)
    if args.action == "prefer":
        with lock(safe(state, "transactions/check.lock")):
            path = safe(state, "preferences.json")
            prefs = json.loads(read(path) or b"{}")
            if args.preference == "skip":
                channel.version(args.version)
                prefs["skip"] = args.version
            elif args.preference == "later":
                prefs["later"] = time.time() + 86400
            elif args.preference in ("on", "off"):
                prefs.update(auto=args.preference == "on", later=0)
            else:
                raise ValueError("choose preference")
            write(path, encode(prefs))
            return prefs
    if args.action in ("check", "auto"):
        result = channel.check(state, installed(args, root, state), args.action == "auto")
        if args.action == "check":
            result["vaults"] = [inspect(p) for p in paths]
        return result
    require(not linked(Path(args.root).expanduser()) or Path(args.root).expanduser().exists(),
            "broken target link")
    require(not (root == root.parent or root == Path.home() or root in paths), "invalid skills root")
    if args.confirm and HERE.parent.parent == root:
        with tempfile.TemporaryDirectory() as folder:
            stage = Path(folder) / "mk"
            copy_runner(stage)
            cmd = [sys.executable, "-I", "-B", "-X", "utf8", str(stage / "scripts/update.py"),
                   *sys.argv[1:], "--root", str(root)]
            sys.exit(subprocess.call(cmd))
    if args.action == "update":
        args.verified = load(args, root, state)
    with lock(safe(state, "transactions/write.lock")) if args.confirm else contextlib.nullcontext():
        if args.action == "rollback":
            return restore(args, root, state, paths)
        return run_update(args, root, state, paths)


if __name__ == "__main__":
    try:
        output = main()
    except ERRORS[:-1] as exc:
        output = {} if sys.argv[1:2] == ["auto"] else dict(blocked=str(exc))
    print(encode(output).decode())
    if "blocked" in output or (output.get("applied") and any("blocked" in v for v in output["vaults"])):
        sys.exit(3)
