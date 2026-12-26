#!/usr/bin/env python3
"""Validate public repo safety & atomically deploy manifest-owned skills from MKSkill/skills to global skills dir."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILLS_SRC = REPO_ROOT / "skills"
MANIFEST_PATH = REPO_ROOT / "skills-manifest.json"
VALIDATOR = SKILLS_SRC / "make-skill" / "scripts" / "validate_skill.py"
LEDGER_NAME = ".managed-skills-ledger.json"

LEAK_PATTERNS = [
    ("credential", re.compile(r"(?:^-----BEGIN [A-Z0-9 ]+-----$|(?:sk-|gh[pousr]_|AKIA)[A-Za-z0-9_-]{12,}|Bearer\s+[A-Za-z0-9._-]{16,})")),
    ("abs_win_path", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:\\")),
    ("abs_unix_home", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")),
]
TEXT_EXTS = {".md", ".py", ".json", ".txt", ".yml", ".yaml", ".sh", ".ps1"}


def dir_digest(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    if not root.is_dir():
        return result
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            rel = str(p.relative_to(root)).replace("\\", "/")
            result[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return result


def tree_hash(root: Path) -> str:
    return hashlib.sha256(json.dumps(dir_digest(root), sort_keys=True).encode("utf-8")).hexdigest()


def load_manifest() -> dict:
    if not MANIFEST_PATH.is_file():
        raise SystemExit(f"错误：找不到受管技能清单 {MANIFEST_PATH}")
    data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or not data.get("managed_skills"):
        raise SystemExit("错误：skills-manifest.json 格式无效")
    return data


def load_taboo_terms(taboo_file: Path | None) -> list[str]:
    if not taboo_file:
        return []
    if not taboo_file.is_file():
        raise SystemExit(f"错误：指定的禁词文件不存在：{taboo_file}")
    terms: list[str] = []
    for line in taboo_file.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if 2 <= len(s) <= 24 and not any(ch in s for ch in ("|", "—", "。", "：", "http")):
            terms.append(s)
    if not terms:
        raise SystemExit(f"错误：禁词文件未解析出有效词条：{taboo_file}")
    return sorted(set(terms))


def scan_repo_leaks(repo_root: Path, extra_terms: list[str]) -> list[dict]:
    hits: list[dict] = []
    scan_roots = [repo_root / "skills", repo_root / "vault-template", repo_root / "scripts", repo_root / "README.md", repo_root / "skills-manifest.json"]
    files: list[Path] = []
    for sr in scan_roots:
        if sr.is_file():
            files.append(sr)
        elif sr.is_dir():
            for p in sorted(sr.rglob("*")):
                if p.is_file() and p.suffix.lower() in TEXT_EXTS and "__pycache__" not in p.parts:
                    files.append(p)
    for f in files:
        rel = str(f.relative_to(repo_root)).replace("\\", "/")
        if rel in ("scripts/deploy_local.py", "scripts/diff_back.py"):
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), 1):
            for kind, pat in LEAK_PATTERNS:
                if pat.search(line):
                    # Redacted: NEVER echo secret or private text excerpts
                    hits.append({"file": rel, "line": idx, "kind": kind})
            for term in extra_terms:
                if term in line:
                    hits.append({"file": rel, "line": idx, "kind": "taboo_term"})
    return hits


def validate_managed_skills(skills_src: Path, names: list[str], validator: Path) -> tuple[list[dict], list[dict]]:
    failures: list[dict] = []
    warnings: list[dict] = []
    for name in names:
        skill_dir = skills_src / name
        if not (skill_dir / "SKILL.md").is_file():
            failures.append({"skill": name, "reason": "missing SKILL.md"})
            continue
        proc = subprocess.run(
            [sys.executable, str(validator), str(skill_dir)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        out = (proc.stdout + "\n" + proc.stderr).strip()
        has_warn = bool(re.search(r"warnings\s*=\s*[1-9]|\[WARN\]|警告：\s*[1-9]", out, re.I))
        if proc.returncode != 0:
            failures.append({"skill": name, "returncode": proc.returncode})
        elif has_warn:
            warnings.append({"skill": name, "note": "passed with validator warning (e.g. compact single-file skill)"})
    return failures, warnings


def copy_skill_atomic(src: Path, dst: Path) -> None:
    parent = dst.parent
    parent.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex[:8]
    stage = Path(tempfile.mkdtemp(prefix=f".stage-{dst.name}-{token}-", dir=str(parent)))
    old_tmp = parent / f".old-{dst.name}-{token}"
    try:
        staged_skill = stage / dst.name
        shutil.copytree(src, staged_skill, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        if dst.exists() or dst.is_symlink():
            os.replace(dst, old_tmp)
        os.replace(staged_skill, dst)
        if old_tmp.exists():
            shutil.rmtree(old_tmp)
    except Exception:
        if not dst.exists() and old_tmp.exists():
            os.replace(old_tmp, dst)
        raise
    finally:
        if stage.exists():
            shutil.rmtree(stage, ignore_errors=True)


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="校验公开仓并按受管清单原子部署 Skills 至本机全局目录")
    parser.add_argument("--target", default=str(Path.home() / ".agents" / "skills"), help="本机全局技能目录")
    parser.add_argument("--backup-dir", default=None, help="改前备份目录（默认系统临时区）")
    parser.add_argument("--taboo-file", default=None, help="可选：外部禁词文件路径（每行一词）")
    parser.add_argument("--adopt-existing", action="store_true", help="显式接管目标目录下尚无受管标记的同名技能")
    parser.add_argument("--apply", action="store_true", help="校验全绿且无所有权冲突后执行部署（默认只读预演）")
    args = parser.parse_args()

    manifest = load_manifest()
    names = list(manifest["managed_skills"])

    val_failures, val_warnings = validate_managed_skills(SKILLS_SRC, names, VALIDATOR)
    extra_terms = load_taboo_terms(Path(args.taboo_file).expanduser()) if args.taboo_file else []
    leak_hits = scan_repo_leaks(REPO_ROOT, extra_terms)

    if val_failures or leak_hits:
        print(json.dumps({
            "ok": False,
            "blocked": True,
            "validation_failures": val_failures,
            "validation_warnings": val_warnings,
            "leak_hit_count": len(leak_hits),
            "leak_locations": leak_hits[:30],
        }, ensure_ascii=False, indent=2))
        return 2

    target_root = Path(args.target).expanduser().resolve()
    ledger_path = target_root / LEDGER_NAME
    ledger = json.loads(ledger_path.read_text(encoding="utf-8")) if ledger_path.is_file() else {"schema_version": 1, "skills": {}}
    ledger_skills = ledger.get("skills", {})
    plan: list[dict] = []
    blockers: list[dict] = []

    for name in names:
        src = SKILLS_SRC / name
        dst = target_root / name
        src_h = tree_hash(src)
        if not dst.exists():
            plan.append({"skill": name, "status": "install_new", "src_hash": src_h})
            continue
        if dst.is_symlink():
            blockers.append({"skill": name, "reason": "目标是符号链接/联接，请先核实归属后再部署"})
            continue
        dst_h = tree_hash(dst)
        rec = ledger_skills.get(name)
        if rec:
            if rec.get("owner") != manifest["owner"]:
                blockers.append({"skill": name, "reason": f"目标账本标记属于其他来源：{rec.get('owner')}"})
            elif dst_h == src_h:
                plan.append({"skill": name, "status": "identical", "src_hash": src_h})
            elif dst_h != rec.get("digest"):
                blockers.append({"skill": name, "reason": "目标技能在上次部署后被本地修改，拒绝静默覆盖"})
            else:
                plan.append({"skill": name, "status": "update", "src_hash": src_h})
        else:
            if dst_h == src_h and args.adopt_existing:
                plan.append({"skill": name, "status": "adopt_identical", "src_hash": src_h})
            elif args.adopt_existing:
                plan.append({"skill": name, "status": "adopt_and_update", "src_hash": src_h})
            else:
                blockers.append({"skill": name, "reason": "目标已存在未纳管同名目录（可能为第三方技能或未纳管版本）；确认归属请加 --adopt-existing"})

    if blockers:
        print(json.dumps({
            "ok": False, "dry_run": not args.apply, "blocked": True,
            "target": str(target_root), "blockers": blockers, "plan": plan,
        }, ensure_ascii=False, indent=2))
        return 2

    actionable = [p for p in plan if p["status"] != "identical"]
    if not args.apply:
        print(json.dumps({
            "ok": True, "dry_run": True, "validated_skills": len(names), "leak_hit_count": 0,
            "target": str(target_root), "actionable_count": len(actionable), "plan": plan,
        }, ensure_ascii=False, indent=2))
        return 0

    if not actionable:
        print(json.dumps({
            "ok": True, "dry_run": False, "changed": False, "validated_skills": len(names),
            "target": str(target_root), "note": "所有受管技能均为最新，无需写入。",
        }, ensure_ascii=False, indent=2))
        return 0

    ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
    backup_root = Path(args.backup_dir).expanduser() if args.backup_dir else (Path(tempfile.gettempdir()) / f"mkskill-deploy-backup-{ts}")
    deployed: list[str] = []
    backed_up: list[str] = []

    for item in actionable:
        name = item["skill"]
        src = SKILLS_SRC / name
        dst = target_root / name
        if item["status"] != "adopt_identical":
            if dst.exists():
                backup_root.mkdir(parents=True, exist_ok=True)
                shutil.copytree(dst, backup_root / name, dirs_exist_ok=True)
                backed_up.append(name)
            copy_skill_atomic(src, dst)
            if tree_hash(dst) != item["src_hash"]:
                raise SystemExit(f"错误：部署后目标目录哈希校验失败：{name}")
        ledger_skills[name] = {
            "owner": manifest["owner"],
            "package_version": manifest["package_version"],
            "digest": item["src_hash"],
            "deployed_at": dt.datetime.now().isoformat(timespec="seconds"),
        }
        deployed.append(name)

    ledger["skills"] = ledger_skills
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_ledger = ledger_path.with_name(f".{LEDGER_NAME}.{uuid.uuid4().hex[:8]}.tmp")
    tmp_ledger.write_text(json.dumps(ledger, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_ledger, ledger_path)

    print(json.dumps({
        "ok": True, "dry_run": False, "changed": True,
        "validated_skills": len(names), "leak_hit_count": 0,
        "target": str(target_root), "deployed": deployed,
        "backup_dir": str(backup_root) if backed_up else None,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
