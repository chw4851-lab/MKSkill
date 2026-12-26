#!/usr/bin/env python3
"""Zero-dependency personal AI vault lifecycle operations: init, check, upgrade, rollback."""
from __future__ import annotations

import argparse
import datetime as dt
import difflib
import hashlib
import json
import os
import re
import shutil
import sys
import uuid
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TEMPLATE = SKILL_ROOT / "assets" / "vault-template"

CODE_MARKERS = {
    "package.json", "pyproject.toml", "cargo.toml", "go.mod",
    "pom.xml", "build.gradle", "build.gradle.kts", "makefile",
    "cmakelists.txt", "composer.json", "gemfile",
}
SYSTEM_DIR_NAMES = {
    "windows", "program files", "program files (x86)", "programdata",
    "system32", "etc", "usr", "bin", "sbin", "var", "system", "library",
}
HIDDEN_HOST_MARKERS = {".orca", ".agents", ".claude", ".codex", ".gemini"}
BENIGN_OS_FILES = {".ds_store", "desktop.ini", "thumbs.db"}
IGNORED_SCAN_DIRS = {".git", ".workspace", ".trash", "node_modules", "__pycache__"}
CONFLICT_PATTERNS = ("sfconflict", "sync-conflict", "冲突副本", "(conflict")
FENCED_CODE_RE = re.compile(r"```[\s\S]*?```", re.M)
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
WIKILINK_RE = re.compile(r"\[\[([^\]|#]+)")

MAX_SCAN_DEPTH = 6
MAX_SCAN_FILES = 2000


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def atomic_write_json(path: Path, obj: dict) -> None:
    raw = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw)


def safe_rel_path(base: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel.strip() or rel.startswith(("/", "\\")) or ":" in rel:
        raise ValueError(f"非法相对路径：{rel!r}")
    p = (base / rel).resolve()
    base_res = base.resolve()
    try:
        p.relative_to(base_res)
    except ValueError as exc:
        raise ValueError(f"路径越界：{rel!r}") from exc
    return p


def load_and_validate_template_meta(template_dir: Path) -> dict:
    meta_path = template_dir / "template-meta.json"
    if not meta_path.is_file():
        raise SystemExit(f"错误：找不到模板清单 {meta_path}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if meta.get("schema_version") != 1:
        raise SystemExit("错误：不支持的模板清单 schema_version")
    managed = meta.get("managed_files", [])
    seed_once = meta.get("seed_once_files", [])
    req_dirs = meta.get("required_dirs", [])
    seen_lower: set[str] = set()
    for rel in managed + seed_once:
        p = safe_rel_path(template_dir, rel)
        if not p.is_file() or p.is_symlink():
            raise SystemExit(f"错误：模板缺失或含符号链接文件：{rel}")
        low = rel.replace("\\", "/").lower()
        if low in seen_lower:
            raise SystemExit(f"错误：模板清单存在重复或大小写冲突路径：{rel}")
        seen_lower.add(low)
    for rel_dir in req_dirs:
        safe_rel_path(template_dir, rel_dir)
    if set(managed) & set(seed_once):
        raise SystemExit("错误：managed_files 与 seed_once_files 存在重叠")
    return meta


def check_danger_directory(target: Path) -> str | None:
    resolved = target.resolve()
    home = Path.home().resolve()
    if resolved == resolved.parent:
        return "目标目录为磁盘或系统根目录，禁止建库"
    if resolved == home:
        return "目标目录为用户主目录本身，请在其下指定独立空子目录"
    lower_parts = [p.lower() for p in resolved.parts]
    for marker in HIDDEN_HOST_MARKERS:
        if marker in lower_parts:
            return f"目标目录位于宿主配置目录（{marker}）内，禁止建库"
    if any(part in SYSTEM_DIR_NAMES for part in lower_parts[:3]):
        return f"目标目录位于系统保留路径内，禁止建库"
    if resolved.exists() and resolved.is_dir():
        top_names = {p.name.lower() for p in resolved.iterdir()}
        hit_markers = sorted(top_names & CODE_MARKERS)
        if hit_markers:
            return f"检测到代码工程标识文件（{', '.join(hit_markers)}），禁止直接建个人工作库"
        if any(name.endswith((".csproj", ".sln")) for name in top_names):
            return "检测到代码工程解决方案文件，禁止直接建个人工作库"
    return None


def split_init_entries(target: Path) -> tuple[list[str], list[str]]:
    benign: list[str] = []
    blocking: list[str] = []
    for p in sorted(target.iterdir(), key=lambda x: x.name):
        if p.is_file() and not p.is_symlink() and p.name.lower() in BENIGN_OS_FILES:
            benign.append(p.name)
        else:
            blocking.append(p.name)
    return benign, blocking


def find_incomplete_txs(vault: Path) -> list[str]:
    tx_dir = vault / ".workspace" / "transactions"
    if not tx_dir.is_dir():
        return []
    pending: list[str] = []
    for tf in sorted(tx_dir.glob("*.json")):
        try:
            data = json.loads(tf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not data.get("rolled_back", False) and data.get("state") == "in_progress":
            pending.append(str(data.get("tx_id") or tf.stem))
    return pending


def bounded_scan(root: Path, max_depth: int = MAX_SCAN_DEPTH, max_files: int = MAX_SCAN_FILES) -> tuple[list[Path], bool]:
    files: list[Path] = []
    truncated = False
    if not root.exists():
        return files, False
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        depth = len(cur.parts) - base_depth
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_SCAN_DIRS)
        if depth >= max_depth:
            if dirnames:
                truncated = True
            dirnames[:] = []
        for name in sorted(filenames):
            files.append(cur / name)
            if len(files) >= max_files:
                return files, True
    return files, truncated


def detect_sync_conflicts(root: Path) -> list[str]:
    hits: list[str] = []
    if not root.exists():
        return hits
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_SCAN_DIRS)
        cur = Path(dirpath)
        for name in sorted(filenames):
            low = name.lower()
            if any(pat in low for pat in CONFLICT_PATTERNS):
                hits.append(str((cur / name).relative_to(root)).replace("\\", "/"))
    return hits


def cmd_init(args: argparse.Namespace) -> int:
    template_dir = Path(args.template).expanduser().resolve()
    target = Path(args.target).expanduser().resolve()
    meta = load_and_validate_template_meta(template_dir)

    danger = check_danger_directory(target)
    if danger:
        print(json.dumps({
            "ok": False,
            "action": "init",
            "blocked": True,
            "target": str(target),
            "reason": danger,
            "suggestion": "请另选一个全新的独立空文件夹存放个人工作库。",
        }, ensure_ascii=False, indent=2))
        return 2

    preserved_os_files: list[str] = []
    if target.exists():
        if not target.is_dir():
            print(json.dumps({
                "ok": False, "action": "init", "blocked": True,
                "target": str(target), "reason": "目标路径已存在且不是目录",
            }, ensure_ascii=False, indent=2))
            return 2
        # Clean empty-dir gate: exempt only benign OS metadata ordinary files and preserve them untouched
        preserved_os_files, blocking_entries = split_init_entries(target)
        if blocking_entries:
            print(json.dumps({
                "ok": False,
                "action": "init",
                "blocked": True,
                "target": str(target),
                "reason": "目标目录非空（含已有文件、隐藏目录或子目录）。当前版本 init 仅接受确认后的干净空目录（仅原样放行 .DS_Store / desktop.ini / Thumbs.db）；已有笔记库无损接入暂未开放，已拒写并保持原目录 0 改动。",
                "existing_top_entries_preview": blocking_entries[:10],
                "existing_top_entry_count": len(blocking_entries),
            }, ensure_ascii=False, indent=2))
            return 2

    if not args.apply:
        print(json.dumps({
            "ok": True,
            "dry_run": True,
            "action": "init",
            "target": str(target),
            "directory_kind": "clean_empty_dir",
            "preserved_os_files": preserved_os_files,
            "template_version": meta["template_version"],
            "will_create_dirs": meta["required_dirs"],
            "will_create_managed": meta["managed_files"],
            "will_create_seed_once": meta["seed_once_files"],
            "next_step": "请确认目标路径无误后，追加 --apply 执行建库。",
        }, ensure_ascii=False, indent=2))
        return 0

    target.mkdir(parents=True, exist_ok=True)
    preserved_os_files, blocking_entries = split_init_entries(target)
    if blocking_entries:
        print(json.dumps({"ok": False, "action": "init", "blocked": True, "reason": "写入前复核发现目录已变为非空，已中止"}, ensure_ascii=False, indent=2))
        return 2

    for rel_dir in meta["required_dirs"]:
        safe_rel_path(target, rel_dir).mkdir(parents=True, exist_ok=True)

    ws_dir = target / ".workspace"
    baselines_dir = ws_dir / "baselines"
    (ws_dir / "backups").mkdir(parents=True, exist_ok=True)
    (ws_dir / "transactions").mkdir(parents=True, exist_ok=True)
    baselines_dir.mkdir(parents=True, exist_ok=True)

    managed_records: dict[str, dict] = {}
    created: list[str] = []

    for rel in meta["managed_files"]:
        src = safe_rel_path(template_dir, rel)
        dst = safe_rel_path(target, rel)
        raw = src.read_bytes()
        h = sha256_bytes(raw)
        atomic_write_bytes(dst, raw)
        atomic_write_bytes(safe_rel_path(baselines_dir, rel), raw)
        if sha256_file(dst) != h:
            raise SystemExit(f"错误：写入校验失败：{rel}")
        managed_records[rel] = {
            "ownership": "official_managed",
            "baseline_hash": h,
            "template_version": meta["template_version"],
        }
        created.append(rel)

    for rel in meta["seed_once_files"]:
        src = safe_rel_path(template_dir, rel)
        dst = safe_rel_path(target, rel)
        raw = src.read_bytes()
        atomic_write_bytes(dst, raw)
        created.append(rel)

    manifest = {
        "schema_version": 1,
        "vault_id": uuid.uuid4().hex[:12],
        "layout": meta["layout"],
        "template_version": meta["template_version"],
        "initialized_at": dt.datetime.now().isoformat(timespec="seconds"),
        "managed_files": managed_records,
        "seed_once_files": meta["seed_once_files"],
    }
    atomic_write_json(ws_dir / "manifest.json", manifest)

    print(json.dumps({
        "ok": True,
        "dry_run": False,
        "action": "init",
        "target": str(target),
        "preserved_os_files": preserved_os_files,
        "created_count": len(created),
        "created": created,
        "verification_honest_status": {
            "files_created": True,
            "entry_loaded_by_host": "unverified_until_opened_in_host",
            "passive_recording_authorized": False,
            "cross_session_verified": False,
        },
        "important_notice": f"工作库目录已创建：{target}。请切换至该目录开启新对话验证入口加载；首次长期记录前代理会征求你的留存授权。",
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    vault = Path(args.vault).expanduser().resolve()
    if not vault.is_dir():
        print(f"错误：工作库目录不存在：{vault}", file=sys.stderr)
        return 1

    ok_items: list[str] = []
    faults: list[str] = []
    review_items: list[str] = []

    manifest_path = vault / ".workspace" / "manifest.json"
    manifest = None
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("schema_version") == 1 and manifest.get("managed_files"):
            ok_items.append(f"受管清单可读（template_version={manifest.get('template_version')}，受管文件 {len(manifest['managed_files'])} 份）")
        else:
            faults.append(".workspace/manifest.json 结构不完整或受管文件清单为空")
    else:
        faults.append("缺少 .workspace/manifest.json（未初始化或清单丢失）")

    for req_file, label in (
        ("AGENTS.md", "总入口 AGENTS.md"),
        ("工作规则/个人规则/我的工作习惯.md", "个人规则层入口 我的工作习惯.md"),
        ("品味库/00_全局品味母本.md", "全局品味母本"),
    ):
        fp = vault / req_file
        if fp.is_file() and fp.stat().st_size > 0:
            ok_items.append(f"{label} 存在且可读")
        else:
            faults.append(f"缺失或为空：{req_file}")

    if manifest and manifest.get("managed_files"):
        for rel, info in manifest["managed_files"].items():
            fp = vault / rel
            base_fp = vault / ".workspace" / "baselines" / rel
            if not base_fp.is_file():
                faults.append(f"缺少官方基线原文备份：.workspace/baselines/{rel}")
            if not fp.is_file():
                review_items.append(f"受管文件缺失（若为有意删除，升级将停止并提示）：{rel}")
            else:
                cur_h = sha256_file(fp)
                if cur_h != info.get("baseline_hash"):
                    review_items.append(f"官方受管文件已被本地修改（建议将个人规则迁入 工作规则/个人规则/）：{rel}")
                else:
                    ok_items.append(f"官方受管文件一致：{rel}")

    for pending_tx in find_incomplete_txs(vault):
        faults.append(f"检测到未完成的升级事务 {pending_tx}（可能中途中断），请先执行 rollback 恢复干净状态")

    conflicts = detect_sync_conflicts(vault)
    for c in conflicts:
        faults.append(f"检测到云盘同步冲突副本：{c}")
    if not conflicts:
        ok_items.append("未发现云盘同步冲突副本")

    recent = vault / "近期动态.md"
    if recent.is_file():
        long_lines = []
        for idx, line in enumerate(recent.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("- ") and len(stripped) > 120:
                long_lines.append(f"第 {idx} 行（{len(stripped)} 字）")
        if long_lines:
            review_items.append(f"近期动态.md 存在超过 120 字的条目：{', '.join(long_lines[:5])}")
        else:
            ok_items.append("近期动态.md 单条长度符合 ≤120 字规范")

    # Only inspect top-level files in 输入/ (excluding ongoing subdirectories like 输入/生活事务/)
    inbox = vault / "输入"
    if inbox.is_dir():
        cutoff = dt.datetime.now().timestamp() - 30 * 86400
        old_root_files = [
            f.name for f in sorted(inbox.iterdir())
            if f.is_file() and f.stat().st_mtime < cutoff
        ]
        if old_root_files:
            review_items.append(f"输入/ 根目录有超过 30 天未动的文件（共 {len(old_root_files)} 份，供人工确认是否需归位）：{', '.join(old_root_files[:5])}")
        else:
            ok_items.append("输入/ 根目录无超 30 天滞留文件")

    files, truncated = bounded_scan(vault, max_depth=MAX_SCAN_DEPTH, max_files=MAX_SCAN_FILES)
    md_files = [f for f in files if f.suffix.lower() == ".md"]
    rel_index = {str(f.relative_to(vault).with_suffix("")).replace("\\", "/") for f in md_files}
    stem_counts: dict[str, int] = {}
    for f in md_files:
        stem_counts[f.stem] = stem_counts.get(f.stem, 0) + 1

    broken_links: list[str] = []
    unverified_bare_links = 0
    for f in md_files:
        text = f.read_text(encoding="utf-8", errors="replace")
        # Ignore fenced code blocks and inline backticks so rule examples never false-alarm
        cleaned = INLINE_CODE_RE.sub("", FENCED_CODE_RE.sub("", text))
        for match in WIKILINK_RE.finditer(cleaned):
            target_ref = match.group(1).strip().replace("\\", "/")
            if not target_ref or target_ref.startswith(("http://", "https://")):
                continue
            target_no_ext = target_ref[:-3] if target_ref.endswith(".md") else target_ref
            if "/" in target_no_ext:
                exists = target_no_ext in rel_index
                if not exists:
                    try:
                        p_md = safe_rel_path(vault, f"{target_no_ext}.md")
                        p_raw = safe_rel_path(vault, target_ref)
                        exists = p_md.is_file() or p_raw.is_file()
                    except ValueError:
                        exists = False
            else:
                exists = target_no_ext in rel_index or stem_counts.get(target_no_ext, 0) >= 1
                if not exists:
                    try:
                        exists = safe_rel_path(vault, f"{target_no_ext}.md").is_file()
                    except ValueError:
                        exists = False
                if not exists and truncated:
                    unverified_bare_links += 1
                    continue
            if not exists:
                broken_links.append(f"{str(f.relative_to(vault)).replace(chr(92), '/')} -> [[{target_ref}]]")
                if len(broken_links) >= 20:
                    break
        if len(broken_links) >= 20:
            break

    if broken_links:
        review_items.append(f"发现疑似断链（展示前 {len(broken_links)} 条）：{'; '.join(broken_links[:5])}")
    elif truncated:
        ok_items.append(f"在已扫描的 {len(md_files)} 份笔记中未发现确凿路径断链（全库未扫全）")
    else:
        ok_items.append(f"扫描 {len(md_files)} 份笔记未发现断链")
    if truncated:
        extra = f"；另有 {unverified_bare_links} 条短名引用因未扫全暂不定性断链" if unverified_bare_links else ""
        review_items.append(f"目录扫描达到上限（深度 {MAX_SCAN_DEPTH} / 文件数 {MAX_SCAN_FILES}），超出范围未核全{extra}")

    print(json.dumps({
        "ok": len(faults) == 0,
        "read_only": True,
        "vault": str(vault),
        "scan_truncated": truncated,
        "check_complete": not truncated,
        "broken_link_count": len(broken_links),
        "unverified_bare_link_count": unverified_bare_links,
        "正常项": ok_items,
        "明确故障": faults,
        "需人工判断项": review_items,
    }, ensure_ascii=False, indent=2))
    return 0 if not faults else 2


def cmd_upgrade(args: argparse.Namespace) -> int:
    vault = Path(args.vault).expanduser().resolve()
    template_dir = Path(args.template).expanduser().resolve()
    manifest_path = vault / ".workspace" / "manifest.json"
    if not manifest_path.is_file():
        print(f"错误：找不到受管清单 {manifest_path}。", file=sys.stderr)
        return 1

    pending_txs = find_incomplete_txs(vault)
    if pending_txs:
        print(json.dumps({
            "ok": False, "action": "upgrade", "blocked": True,
            "reason": f"检测到未完成的升级事务（{', '.join(pending_txs)}），请先执行 rollback 恢复干净状态后再升级",
        }, ensure_ascii=False, indent=2))
        return 3

    # Check cloud sync conflicts across ALL managed surfaces (AGENTS.md, CLAUDE.md, 通用规则, .workspace)
    sync_conflicts = []
    for f in vault.iterdir():
        if f.is_file() and f.name.lower().startswith(("agents", "claude")) and any(p in f.name.lower() for p in CONFLICT_PATTERNS):
            sync_conflicts.append(f.name)
    for sub in (vault / "工作规则" / "通用规则", vault / ".workspace"):
        if sub.is_dir():
            for rel in detect_sync_conflicts(sub):
                sync_conflicts.append(f"{sub.relative_to(vault)}/{rel}".replace("\\", "/"))
    if sync_conflicts:
        print(json.dumps({
            "ok": False, "action": "upgrade", "blocked": True,
            "reason": "检测到受管区域存在云盘同步冲突副本，已整批暂停升级",
            "conflicts": sync_conflicts,
        }, ensure_ascii=False, indent=2))
        return 3

    meta = load_and_validate_template_meta(template_dir)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or not manifest.get("vault_id"):
        print("错误：manifest.json 无效或缺少 vault_id。", file=sys.stderr)
        return 1

    baselines_dir = vault / ".workspace" / "baselines"
    managed_records = manifest.get("managed_files", {})

    plan: list[dict] = []
    blockers: list[dict] = []

    for rel in meta["managed_files"]:
        src = safe_rel_path(template_dir, rel)
        dst = safe_rel_path(vault, rel)
        new_bytes = src.read_bytes()
        new_hash = sha256_bytes(new_bytes)
        rec = managed_records.get(rel)
        base_hash = rec.get("baseline_hash") if rec else None
        base_fp = safe_rel_path(baselines_dir, rel)
        local_exists = dst.is_file()
        local_hash = sha256_file(dst) if local_exists else None

        if rec is None:
            if not local_exists:
                status = "add"
            elif local_hash == new_hash:
                status = "adopt_identical"
            else:
                status = "collision_skip"
                blockers.append({"path": rel, "status": status, "reason": "目标路径已存在非受管同名文件，整批暂停以防覆盖"})
        else:
            if not base_fp.is_file():
                status = "missing_baseline"
                blockers.append({"path": rel, "status": status, "reason": "缺少旧版官方基线原文，无法安全比对"})
            elif not local_exists:
                status = "deleted_by_user"
                if new_hash != base_hash:
                    blockers.append({"path": rel, "status": status, "reason": "用户已删除该受管文件而官方有新版，整批暂停等待人工决定"})
            elif local_hash == new_hash:
                status = "refresh_baseline" if base_hash != new_hash else "unchanged"
            elif local_hash == base_hash and new_hash != base_hash:
                status = "update"
            elif local_hash != base_hash and new_hash == base_hash:
                status = "keep_local"
            else:
                status = "conflict"
                base_lines = base_fp.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
                local_lines = dst.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
                new_lines = new_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
                blockers.append({
                    "path": rel,
                    "status": "conflict",
                    "reason": "本地修改了官方受管文件且官方也有新版；整批暂停绝不覆盖，请先将本地修改迁入 工作规则/个人规则/",
                    "diff_local_vs_baseline": "".join(difflib.unified_diff(base_lines, local_lines, fromfile="baseline", tofile="local")),
                    "diff_official_vs_baseline": "".join(difflib.unified_diff(base_lines, new_lines, fromfile="baseline", tofile="official-new")),
                })

        plan.append({"path": rel, "status": status})

    actionable = [p for p in plan if p["status"] in ("update", "add", "adopt_identical", "refresh_baseline")]

    if blockers:
        print(json.dumps({
            "ok": False,
            "dry_run": not args.apply,
            "action": "upgrade",
            "blocked": True,
            "from_version": manifest.get("template_version"),
            "to_version": meta["template_version"],
            "plan": plan,
            "blockers": blockers,
            "note": "存在未解决阻塞项，已整批拒写，manifest 版本未推进。",
        }, ensure_ascii=False, indent=2))
        return 3

    if not actionable and manifest.get("template_version") == meta["template_version"]:
        print(json.dumps({
            "ok": True,
            "dry_run": not args.apply,
            "action": "upgrade",
            "changed": False,
            "version": manifest.get("template_version"),
            "plan": plan,
            "note": "所有受管文件均为最新，无需写入，未创建空备份与空事务。",
        }, ensure_ascii=False, indent=2))
        return 0

    if not args.apply:
        print(json.dumps({
            "ok": True,
            "dry_run": True,
            "action": "upgrade",
            "changed": True,
            "from_version": manifest.get("template_version"),
            "to_version": meta["template_version"],
            "plan": plan,
            "note": "预检全部安全无冲突，追加 --apply 执行原子升级（仅备受管文件）。",
        }, ensure_ascii=False, indent=2))
        return 0

    tx_id = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f") + "-" + uuid.uuid4().hex[:4]
    backup_dir = vault / ".workspace" / "backups" / tx_id
    backup_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(backup_dir / "manifest.json", manifest_path.read_bytes())
    if baselines_dir.is_dir():
        shutil.copytree(baselines_dir, backup_dir / "baselines", dirs_exist_ok=True)

    # WAL Stage 1: back up all target files and persist an in_progress transaction BEFORE touching any managed file
    staged_ops: list[dict] = []
    tx_entries: list[dict] = []
    for item in actionable:
        rel = item["path"]
        status = item["status"]
        src = safe_rel_path(template_dir, rel)
        dst = safe_rel_path(vault, rel)
        new_bytes = src.read_bytes()
        new_hash = sha256_bytes(new_bytes)

        if status == "update":
            old_bytes = dst.read_bytes()
            old_hash = sha256_bytes(old_bytes)
            atomic_write_bytes(backup_dir / "files" / rel, old_bytes)
            tx_entries.append({"path": rel, "action": "update", "before_hash": old_hash, "after_hash": new_hash})
        elif status == "add":
            tx_entries.append({"path": rel, "action": "add", "before_hash": None, "after_hash": new_hash})
        else:
            tx_entries.append({"path": rel, "action": status, "before_hash": None, "after_hash": new_hash})
        staged_ops.append({"rel": rel, "status": status, "dst": dst, "new_bytes": new_bytes, "new_hash": new_hash})

    prev_version = manifest.get("template_version")
    tx_path = vault / ".workspace" / "transactions" / f"{tx_id}.json"
    tx_record = {
        "schema_version": 1,
        "tx_id": tx_id,
        "vault_id": manifest["vault_id"],
        "state": "in_progress",
        "rolled_back": False,
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
        "from_version": prev_version,
        "to_version": meta["template_version"],
        "backup_dir": str(backup_dir.relative_to(vault)).replace("\\", "/"),
        "entries": tx_entries,
    }
    atomic_write_json(tx_path, tx_record)

    # WAL Stage 2: write managed files and baselines
    for op in staged_ops:
        rel = op["rel"]
        status = op["status"]
        dst = op["dst"]
        new_bytes = op["new_bytes"]
        new_hash = op["new_hash"]

        if status in ("update", "add"):
            atomic_write_bytes(dst, new_bytes)
            atomic_write_bytes(safe_rel_path(baselines_dir, rel), new_bytes)
            if sha256_file(dst) != new_hash:
                raise SystemExit(f"错误：升级后文件校验失败：{rel}")
        else:
            atomic_write_bytes(safe_rel_path(baselines_dir, rel), new_bytes)
        managed_records[rel] = {
            "ownership": "official_managed",
            "baseline_hash": new_hash,
            "template_version": meta["template_version"],
        }

    # WAL Stage 3: commit manifest and mark transaction committed
    manifest["template_version"] = meta["template_version"]
    manifest["managed_files"] = managed_records
    manifest["last_upgraded_at"] = dt.datetime.now().isoformat(timespec="seconds")
    atomic_write_json(manifest_path, manifest)

    tx_record["state"] = "committed"
    tx_record["committed_at"] = dt.datetime.now().isoformat(timespec="seconds")
    atomic_write_json(tx_path, tx_record)

    print(json.dumps({
        "ok": True,
        "dry_run": False,
        "action": "upgrade",
        "changed": True,
        "tx_id": tx_id,
        "from_version": prev_version,
        "to_version": meta["template_version"],
        "applied": [e["path"] for e in tx_entries],
        "backup_dir": tx_record["backup_dir"],
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    vault = Path(args.vault).expanduser().resolve()
    manifest_path = vault / ".workspace" / "manifest.json"
    tx_dir = vault / ".workspace" / "transactions"
    if not manifest_path.is_file() or not tx_dir.is_dir():
        print("错误：缺少受管清单或升级事务目录。", file=sys.stderr)
        return 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    # Strict chain-head: only the latest un-rolled-back transaction is eligible
    active_txs = []
    for tf in sorted(tx_dir.glob("*.json")):
        data = json.loads(tf.read_text(encoding="utf-8"))
        if not data.get("rolled_back", False):
            active_txs.append((tf, data))

    if not active_txs:
        print(json.dumps({"ok": False, "action": "rollback", "blocked": True, "reason": "没有可回退的未撤销事务（禁止重复回退）"}, ensure_ascii=False, indent=2))
        return 3

    head_path, tx = active_txs[-1]
    if args.tx and args.tx != tx["tx_id"]:
        print(json.dumps({
            "ok": False, "action": "rollback", "blocked": True,
            "reason": f"只允许回退当前最新未撤销事务 {tx['tx_id']}，禁止越级回退 {args.tx}",
        }, ensure_ascii=False, indent=2))
        return 3

    if tx.get("vault_id") != manifest.get("vault_id"):
        print(json.dumps({"ok": False, "action": "rollback", "blocked": True, "reason": "事务所属 vault_id 与当前工作库不匹配"}, ensure_ascii=False, indent=2))
        return 3

    backup_dir = vault / tx["backup_dir"]
    if not backup_dir.is_dir() or not (backup_dir / "manifest.json").is_file():
        print(json.dumps({"ok": False, "action": "rollback", "blocked": True, "reason": "事务对应备份不完整，拒绝回退"}, ensure_ascii=False, indent=2))
        return 3

    is_interrupted = tx.get("state") == "in_progress"
    blockers: list[dict] = []
    plan: list[dict] = []
    for entry in tx.get("entries", []):
        rel = entry["path"]
        dst = safe_rel_path(vault, rel)
        cur_hash = sha256_file(dst) if dst.is_file() else None
        if is_interrupted:
            allowed_hashes = {entry["after_hash"], entry.get("before_hash")}
            if cur_hash not in allowed_hashes:
                blockers.append({"path": rel, "reason": "该受管文件与中断升级前后基线均不匹配，已整批暂停回退"})
                continue
        elif cur_hash != entry["after_hash"]:
            blockers.append({"path": rel, "reason": "该受管文件在升级后又被修改，整批暂停回退以防清单失配或覆盖后续改动"})
            continue
        if entry["action"] == "update":
            bk_file = backup_dir / "files" / rel
            if not bk_file.is_file() or sha256_file(bk_file) != entry["before_hash"]:
                blockers.append({"path": rel, "reason": "备份文件缺失或哈希不匹配"})
                continue
            plan.append({"path": rel, "status": "restore_from_backup"})
        elif entry["action"] == "add":
            plan.append({"path": rel, "status": "remove_added_file"})
        else:
            plan.append({"path": rel, "status": "restore_baseline_only"})

    if blockers:
        print(json.dumps({
            "ok": False, "dry_run": not args.apply, "action": "rollback", "blocked": True,
            "tx_id": tx["tx_id"], "blockers": blockers,
            "note": "存在升级后改动或备份缺损，已整批拒写，0 文件改动、manifest 保持一致。",
        }, ensure_ascii=False, indent=2))
        return 3

    if not args.apply:
        print(json.dumps({
            "ok": True, "dry_run": True, "action": "rollback",
            "tx_id": tx["tx_id"], "plan": plan,
            "note": "整批预检通过（绝不触碰升级后新增的用户项目与个人记录），加 --apply 执行。",
        }, ensure_ascii=False, indent=2))
        return 0

    restored: list[str] = []
    for item in plan:
        rel = item["path"]
        dst = safe_rel_path(vault, rel)
        if item["status"] == "restore_from_backup":
            atomic_write_bytes(dst, (backup_dir / "files" / rel).read_bytes())
            restored.append(rel)
        elif item["status"] == "remove_added_file":
            if dst.is_file():
                dst.unlink()
            restored.append(rel)

    # Atomically restore baselines and manifest together
    baselines_dir = vault / ".workspace" / "baselines"
    old_baselines = backup_dir / "baselines"
    if baselines_dir.is_dir():
        shutil.rmtree(baselines_dir)
    if old_baselines.is_dir():
        shutil.copytree(old_baselines, baselines_dir)
    else:
        baselines_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(manifest_path, (backup_dir / "manifest.json").read_bytes())

    tx["rolled_back"] = True
    tx["state"] = "rolled_back"
    tx["rolled_back_at"] = dt.datetime.now().isoformat(timespec="seconds")
    atomic_write_json(head_path, tx)

    print(json.dumps({
        "ok": True, "dry_run": False, "action": "rollback",
        "tx_id": tx["tx_id"], "restored": restored,
    }, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="个人工作库基础运维脚本（零依赖标准库）")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="探测或初始化干净空目录工作库")
    p_init.add_argument("target", help="目标工作库目录（当前版本仅接受干净空目录）")
    p_init.add_argument("--template", default=str(DEFAULT_TEMPLATE), help="模板目录路径")
    p_init.add_argument("--apply", action="store_true", help="确认执行写入（默认只读预演）")

    p_check = sub.add_parser("check", help="严格只读健康体检")
    p_check.add_argument("vault", help="工作库目录")

    p_up = sub.add_parser("upgrade", help="整批安全升级官方受管文件（遇任何阻塞整批停）")
    p_up.add_argument("vault", help="工作库目录")
    p_up.add_argument("--template", default=str(DEFAULT_TEMPLATE), help="新版模板目录")
    p_up.add_argument("--apply", action="store_true", help="确认执行升级（默认只读预演）")

    p_rb = sub.add_parser("rollback", help="链头整批安全回退（不删除升级后用户新增内容）")
    p_rb.add_argument("vault", help="工作库目录")
    p_rb.add_argument("--tx", default=None, help="指定事务编号（仅允许最新未撤销事务）")
    p_rb.add_argument("--apply", action="store_true", help="确认执行回退（默认只读预演）")

    args = parser.parse_args()
    handlers = {"init": cmd_init, "check": cmd_check, "upgrade": cmd_upgrade, "rollback": cmd_rollback}
    return handlers[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
