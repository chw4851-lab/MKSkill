#!/usr/bin/env python3
"""Deterministic structure, security, link, and cross-client validator for Skills."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from urllib.parse import unquote

MAX_NAME_LEN = 64
MAX_DESC_LEN = 1024
RECOMMENDED_DESC_LEN = 320
RECOMMENDED_BODY_LINES = 300
HARD_BODY_LINES = 500
ALLOWED_KEYS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
TEXT_SUFFIXES = {".md", ".py", ".sh", ".ps1", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".txt"}
SKIP_DIR_NAMES = {"__pycache__", ".git", ".pytest_cache", "node_modules"}

# 1. Hard secrets: ALWAYS ERROR, never exempted, never echoed
SECRET_PATTERNS = [
    (r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b", "疑似 API Key (sk-*)"),
    (r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "疑似 GitHub Token"),
    (r"\bAIza[0-9A-Za-z\-_]{25,}\b", "疑似 Google API Key"),
    (r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "疑似 Slack Token"),
    (r"\bAKIA[0-9A-Z]{16}\b", "疑似 AWS Access Key"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "疑似私钥明文"),
]

# 2. Forbidden project brand inside universal global skills (split literal to avoid self-match)
FORBIDDEN_BRAND_RE = re.compile(r"\bMK" + r"Skill\b", re.IGNORECASE)

# 3. Hardcoded model names: WARN, NOT disabled by --allow-local
MODEL_PATTERNS = [
    (r"\bgpt-(?:4o(?:-mini)?|[456]\.\d+(?:-[a-z0-9-]+)?)\b", "具体 GPT 模型型号硬编码"),
    (r"\bgemini-\d+(?:\.\d+)?-[a-z0-9-]+\b", "具体 Gemini 模型型号硬编码"),
    (r"\bclaude-(?:opus|sonnet|haiku|3(?:\.\d)?|4(?:\.\d)?|5(?:\.\d)?)[a-z0-9.-]*\b", "具体 Claude 模型型号硬编码"),
    (r"\bdeepseek-v\d+(?:\.\d+)?(?:-[a-z0-9-]+)?\b", "具体 DeepSeek 模型型号硬编码"),
    (r"\bo[134](?:-mini|-preview)?\b", "具体推理模型型号硬编码"),
]

# 4. Local absolute paths: WARN, ONLY this category is exempted by --allow-local
LOCAL_PATH_PATTERNS = [
    (r"(?:file:///)?[A-Za-z]:[\\/](?:Users|workspace|Program Files|AppData|微信|个人录音|飞书)[^\s`\"')>]*", "本机 Windows 绝对路径"),
    (r"/Users/[A-Za-z0-9._-]+/", "本机 macOS 绝对路径"),
    (r"/home/[A-Za-z0-9._-]+/", "本机 Linux 绝对路径"),
]

# Workflow leak hints in description (heuristic warnings)
WORKFLOW_LEAK_PATTERNS = [
    r"第一步.*第二步",
    r"步骤\s*[1一①].*步骤\s*[2二②]",
    r"Phase\s*1.*Phase\s*2",
    r"先[^。；]{2,35}再[^。；]{2,35}(?:最后|然后|接着|并输出|再输出)",
]

# Markdown link supporting optional quoted title: [text](target "title")
MD_LINK_RE = re.compile(
    r"!?\[[^\]]*\]\(\s*(?:<([^>]+)>|([^\s)]+))(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)"
)
BACKTICK_PATH_RE = re.compile(r"`((?:\./)?(?:scripts|references|assets)/[^`\s]+)`")


def strip_paired_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def parse_frontmatter(text: str) -> tuple[dict | None, str, str | None, list[str]]:
    warns: list[str] = []
    if not text.startswith("---"):
        return None, "", "缺少开头 YAML frontmatter（必须以 --- 开始）", warns
    m = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.DOTALL)
    if not m:
        return None, "", "YAML frontmatter 未正确闭合（缺少结束 ---）", warns
    fm_text = m.group(1)
    body = text[m.end() :]

    try:
        import yaml  # type: ignore

        class UniqueKeyLoader(yaml.SafeLoader):
            pass

        def construct_mapping(loader, node, deep=False):
            mapping = {}
            for key_node, value_node in node.value:
                key = loader.construct_object(key_node, deep=deep)
                if not isinstance(key, str):
                    raise ValueError(f"frontmatter 存在非字符串键类型：{type(key).__name__}")
                if key in mapping:
                    raise ValueError(f"frontmatter 存在重复键：{key}")
                mapping[key] = loader.construct_object(value_node, deep=deep)
            return mapping

        UniqueKeyLoader.add_constructor(
            yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping
        )
        data = yaml.load(fm_text, Loader=UniqueKeyLoader)
        if not isinstance(data, dict):
            return None, body, "YAML frontmatter 必须解析为键值对字典", warns
        return data, body, None, warns
    except ImportError:
        # Strict narrow fallback when PyYAML is unavailable
        warns.append("当前 Python 未安装 PyYAML，已退回窄子集解析器（复杂嵌套字段未经完整 YAML 校验）")
        data: dict[str, object] = {}
        lines = fm_text.splitlines()
        idx = 0
        while idx < len(lines):
            raw_line = lines[idx]
            if not raw_line.strip() or raw_line.lstrip().startswith("#"):
                idx += 1
                continue
            if raw_line.startswith((" ", "\t")):
                return None, body, f"frontmatter 第 {idx + 1} 行出现未依附主键的缩进行", warns
            if ":" not in raw_line:
                return None, body, f"frontmatter 第 {idx + 1} 行格式非法（缺少冒号）", warns
            k, v = raw_line.split(":", 1)
            key = k.strip()
            if not key or not re.fullmatch(r"[A-Za-z0-9_-]+", key):
                return None, body, f"frontmatter 第 {idx + 1} 行键名非法", warns
            if key in data:
                return None, body, f"frontmatter 存在重复键：{key}", warns
            v_strip = v.strip()
            if v_strip in (">", ">-", ">+", "|", "|-", "|+"):
                block_lines: list[str] = []
                idx += 1
                while idx < len(lines) and (not lines[idx].strip() or lines[idx].startswith((" ", "\t"))):
                    block_lines.append(lines[idx].strip())
                    idx += 1
                joiner = "\n" if v_strip.startswith("|") else " "
                data[key] = joiner.join(ln for ln in block_lines if ln).strip()
                continue
            if v_strip == "":
                # Nested mapping or list (e.g. metadata:)
                sub_lines: list[str] = []
                idx += 1
                while idx < len(lines) and (not lines[idx].strip() or lines[idx].startswith((" ", "\t"))):
                    if lines[idx].strip():
                        sub_lines.append(lines[idx].strip())
                    idx += 1
                data[key] = sub_lines
                continue
            if v_strip.startswith(("[", "{")):
                return None, body, f"frontmatter 键 '{key}' 使用了流式集合语法，缺 PyYAML 时无法安全校验", warns
            if (v_strip[0] in ('"', "'")) and not (len(v_strip) >= 2 and v_strip[-1] == v_strip[0]):
                return None, body, f"frontmatter 键 '{key}' 引号未闭合", warns
            data[key] = strip_paired_quotes(v_strip)
            idx += 1
        return data, body, None, warns
    except ValueError as exc:
        return None, body, str(exc), warns
    except Exception:
        # Never echo raw YAML lines in case they contain sensitive strings
        return None, body, "YAML frontmatter 语法解析失败（请检查缩进、引号或冒号）", warns


def strip_code_spans_per_line(md_text: str) -> list[tuple[int, str]]:
    """Return (1-based line_no, line_without_code_fences_or_inline_backticks)."""
    result: list[tuple[int, str]] = []
    fence_char: str | None = None
    fence_len = 0
    for idx, ln in enumerate(md_text.splitlines(), 1):
        m = re.match(r"^[ \t]*(`{3,}|~{3,})(.*)$", ln)
        if m:
            marker = m.group(1)
            rest = m.group(2).strip()
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and not rest:
                fence_char = None
                fence_len = 0
            continue
        if fence_char is not None:
            continue
        cleaned = re.sub(r"`[^`]*`", "", ln)
        result.append((idx, cleaned))
    return result


def is_reparse_or_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))
    except OSError:
        return False


def collect_rel_files(root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for fn in filenames:
            if fn.endswith(".pyc") or fn == ".DS_Store":
                continue
            full = Path(dirpath) / fn
            rel = full.relative_to(root).as_posix()
            files[rel] = full
    return files


def check_cross_client_sync(skill_dir: Path, check_root: Path, errors: list[str], warnings: list[str], info: dict) -> None:
    dst_dir = check_root / skill_dir.name
    src_abs = os.path.normcase(os.path.abspath(str(skill_dir)))
    dst_abs = os.path.normcase(os.path.abspath(str(dst_dir)))
    if src_abs == dst_abs:
        errors.append(f"跨端目标不能与真源目录相同：{dst_dir}")
        return
    if not dst_dir.exists():
        errors.append(f"跨端目标目录缺失：{dst_dir}")
        return
    if not dst_dir.is_dir():
        errors.append(f"跨端目标不是目录：{dst_dir}")
        return

    src_real = skill_dir.resolve()
    dst_real = dst_dir.resolve()
    linked = is_reparse_or_link(dst_dir) or is_reparse_or_link(check_root)

    if dst_real == src_real and linked:
        src_files = collect_rel_files(skill_dir)
        # Verify readability through the junction path itself
        unreadable = [rel for rel in src_files if not (dst_dir / rel).is_file()]
        if unreadable:
            errors.append(f"跨端联接下无法读取文件：{', '.join(unreadable[:5])}")
        else:
            info["sync_mode"] = "junction"
            info["junction_verified"] = str(dst_dir)
            info["synced_files"] = len(src_files)
        return

    # Ordinary copy (or broken link pointing elsewhere) -> warn + full-tree byte comparison
    warnings.append(f"跨端目录 {dst_dir} 为普通副本（非真 Junction/Symlink），后续修改不会自动同步")
    info["sync_mode"] = "copy"
    src_files = collect_rel_files(skill_dir)
    dst_files = collect_rel_files(dst_dir)
    missing = sorted(set(src_files) - set(dst_files))
    extra = sorted(set(dst_files) - set(src_files))
    mismatched: list[str] = []
    for rel in sorted(set(src_files) & set(dst_files)):
        try:
            if src_files[rel].read_bytes() != dst_files[rel].read_bytes():
                mismatched.append(rel)
        except OSError as exc:
            errors.append(f"跨端对比读取失败（{rel}）：{exc}")
    if missing:
        errors.append(f"跨端副本缺少文件：{', '.join(missing[:8])}")
    if mismatched:
        errors.append(f"跨端副本内容不一致：{', '.join(mismatched[:8])}")
    if extra:
        warnings.append(f"跨端副本残留多余旧文件：{', '.join(extra[:8])}")


def validate_skill(
    skill_dir: Path,
    check_junction: Path | None = None,
    allow_local: bool = False,
    utility_skill: bool = False,
) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    info: dict[str, object] = {"skill_dir": str(skill_dir)}

    skill_md = skill_dir / "SKILL.md"
    if not skill_dir.is_dir():
        return {"ok": False, "errors": [f"目录不存在：{skill_dir}"], "warnings": [], "info": info}
    if not skill_md.is_file():
        return {"ok": False, "errors": [f"缺少必需文件：{skill_md}"], "warnings": [], "info": info}

    try:
        raw_bytes = skill_md.read_bytes()
    except OSError as exc:
        return {"ok": False, "errors": [f"读取 SKILL.md 失败：{exc}"], "warnings": [], "info": info}

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        errors.append("SKILL.md 包含 UTF-8 BOM，必须改为无 BOM 的 UTF-8")
    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {"ok": False, "errors": [f"SKILL.md 不是有效 UTF-8：{exc}"], "warnings": [], "info": info}

    fm, body, fm_err, fm_warns = parse_frontmatter(content)
    warnings.extend(fm_warns)
    if fm_err or fm is None:
        errors.append(fm_err or "frontmatter 解析失败")
        return {"ok": False, "errors": errors, "warnings": warnings, "info": info}

    # 1. Frontmatter keys (already validated as strings)
    unexpected = sorted(set(fm.keys()) - ALLOWED_KEYS)
    if unexpected:
        errors.append(f"frontmatter 含非标准键：{', '.join(unexpected)}（允许：{', '.join(sorted(ALLOWED_KEYS))}）")

    # 2. Name checks
    name = fm.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append("frontmatter 缺少有效的 name 字段")
    else:
        name = name.strip()
        info["name"] = name
        if name != skill_dir.name:
            errors.append(f"frontmatter name '{name}' 与目录名 '{skill_dir.name}' 不一致")
        if not re.fullmatch(r"[a-z0-9-]+", name):
            errors.append(f"name '{name}' 只能包含小写字母、数字和连字符")
        if name.startswith("-") or name.endswith("-") or "--" in name:
            errors.append(f"name '{name}' 不能以连字符开头/结尾或含连续连字符")
        if len(name) > MAX_NAME_LEN:
            errors.append(f"name 超长（{len(name)} > {MAX_NAME_LEN}）")

    # 3. Description checks
    desc = fm.get("description")
    if not isinstance(desc, str) or not desc.strip():
        errors.append("frontmatter 缺少有效的 description 字段")
        desc = ""
    else:
        desc = desc.strip()
        info["description_chars"] = len(desc)
        if len(desc) > MAX_DESC_LEN:
            errors.append(f"description 超出硬上限（{len(desc)} > {MAX_DESC_LEN}）")
        elif len(desc) > RECOMMENDED_DESC_LEN:
            warnings.append(f"description 偏长（{len(desc)} 字符，建议 ≤{RECOMMENDED_DESC_LEN} 以保持发现成本精简）")
        if "<" in desc or ">" in desc:
            errors.append("description 不能包含尖括号 < 或 >")
        if re.search(r"\[TODO[:\]\s]|TODO:|FIXME:", desc):
            errors.append("description 仍含未完成的 TODO/FIXME 占位符")
        for pat in WORKFLOW_LEAK_PATTERNS:
            if re.search(pat, desc):
                warnings.append("description 疑似剧透执行步骤（易致强模型跳过读取正文，建议只留触发时机与排除边界）")
                break
        is_bg_skill = isinstance(name, str) and name.startswith("context-")
        if not utility_skill and not is_bg_skill:
            if "context-*" not in desc and "后台批处理" not in desc and "无人值守" not in desc:
                warnings.append("交互型 Skill 的 description 未声明后台批处理（context-*）不介入护栏（路由期只看 description）")

    # 4. Body line budget & emptiness
    body_lines = body.splitlines()
    non_empty_lines = [ln for ln in body_lines if ln.strip()]
    info["body_total_lines"] = len(body_lines)
    info["body_non_empty_lines"] = len(non_empty_lines)
    if not non_empty_lines:
        errors.append("SKILL.md 正文为空")

    ref_dir = skill_dir / "references"
    ref_all_md = sorted(ref_dir.rglob("*.md")) if ref_dir.is_dir() else []
    ref_rel_paths = [p.relative_to(skill_dir).as_posix() for p in ref_all_md]
    info["reference_files"] = ref_rel_paths

    nested_refs = [rel for rel in ref_rel_paths if rel.count("/") > 1]
    if nested_refs:
        warnings.append(f"references/ 存在多层嵌套子目录（违反一跳直达）：{', '.join(nested_refs)}")

    if len(body_lines) > HARD_BODY_LINES:
        warnings.append(f"SKILL.md 正文 {len(body_lines)} 行超过上限 {HARD_BODY_LINES} 行，建议按条件拆分进 references/")
    elif len(body_lines) > RECOMMENDED_BODY_LINES:
        warnings.append(f"SKILL.md 正文 {len(body_lines)} 行偏长（> {RECOMMENDED_BODY_LINES} 行），可评估拆分重细则进 references/")
    elif 0 < len(non_empty_lines) < 35 and not ref_rel_paths:
        warnings.append(
            f"SKILL.md 有效正文仅 {len(non_empty_lines)} 行且无 references/ 实战细则，"
            "可能偏抽象口号（建议核查是否补齐模式分流、步骤链、输出配方与正反案例）"
        )

    # 5. Full-package scan (Markdown + scripts + text configs)
    skill_root_resolved = skill_dir.resolve()
    all_files = collect_rel_files(skill_dir)
    referenced_in_skill_md: set[str] = set()

    for rel_str, fpath in sorted(all_files.items()):
        if fpath.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            fbytes = fpath.read_bytes()
        except OSError as exc:
            errors.append(f"{rel_str} 读取失败：{exc}")
            continue
        if len(fbytes) == 0:
            errors.append(f"{rel_str} 为空文件")
            continue
        if fbytes.startswith(b"\xef\xbb\xbf") and rel_str != "SKILL.md":
            errors.append(f"{rel_str} 包含 UTF-8 BOM，必须改为无 BOM 的 UTF-8")
        try:
            ftxt = fbytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{rel_str} 不是有效 UTF-8：{exc}")
            continue

        # A. Hard secrets (ALL text files, NEVER exempted, NEVER echo raw text)
        for idx, raw_ln in enumerate(ftxt.splitlines(), 1):
            for pat, label in SECRET_PATTERNS:
                if re.search(pat, raw_ln):
                    errors.append(f"{rel_str}:L{idx} 检测到{label}（已拦截，不回显原文）")
                    break

        # B. Forbidden project brand inside universal skill package (NEVER exempted by --allow-local)
        brand_hits = [idx for idx, ln in enumerate(ftxt.splitlines(), 1) if FORBIDDEN_BRAND_RE.search(ln)]
        if brand_hits:
            errors.append(f"{rel_str} 包含通用 Skill 禁用品牌词（行 {brand_hits[:5]}）")

        # C. Hardcoded model names (WARN, NEVER exempted by --allow-local; skip regex-literal lines)
        for pat, label in MODEL_PATTERNS:
            hits = [
                idx
                for idx, ln in enumerate(ftxt.splitlines(), 1)
                if re.search(pat, ln, re.IGNORECASE) and not re.search(r'^\s*\(r"', ln)
            ]
            if hits:
                warnings.append(f"{rel_str} 疑似包含{label}（行 {hits[:3]}）")

        # D. Local absolute paths (WARN, ONLY category exempted by --allow-local)
        if not allow_local:
            for pat, label in LOCAL_PATH_PATTERNS:
                hits = []
                for idx, ln in enumerate(ftxt.splitlines(), 1):
                    if (
                        re.search(pat, ln, re.IGNORECASE)
                        and "❌" not in ln
                        and "<" not in ln
                        and not re.search(r'^\s*\(r"', ln)
                    ):
                        hits.append(idx)
                if hits:
                    warnings.append(f"{rel_str} 疑似包含{label}（行 {hits[:3]}）")

        # E. Markdown-specific checks (stripped of code fences & inline backticks!)
        if fpath.suffix.lower() == ".md":
            clean_lines = strip_code_spans_per_line(ftxt)
            for idx, cln in clean_lines:
                if re.search(r"\[TODO[:\]\s]|\bTODO:\s|\bFIXME:\s", cln):
                    errors.append(f"{rel_str}:L{idx} 存在未完成 TODO/FIXME 占位符")
                elif re.search(r"\bTBD\b|待补充", cln):
                    warnings.append(f"{rel_str}:L{idx} 存在疑似待补占位词（TBD/待补充）")

                for m in MD_LINK_RE.finditer(cln):
                    raw_target = (m.group(1) or m.group(2) or "").strip()
                    if not raw_target or raw_target.startswith(("http://", "https://", "mailto:", "file://", "#")):
                        continue
                    path_part = unquote(raw_target.split("#", 1)[0]).strip()
                    if not path_part:
                        continue
                    try:
                        resolved = (fpath.parent / path_part).resolve()
                    except OSError as exc:
                        errors.append(f"{rel_str}:L{idx} 链接路径非法：{raw_target}（{exc}）")
                        continue
                    try:
                        rel_resolved = resolved.relative_to(skill_root_resolved).as_posix()
                    except ValueError:
                        errors.append(f"{rel_str}:L{idx} 相对链接越界到 Skill 目录之外：{raw_target}")
                        continue
                    if not resolved.exists():
                        errors.append(f"{rel_str}:L{idx} 存在断链：{raw_target}")
                    elif not resolved.is_file():
                        errors.append(f"{rel_str}:L{idx} 链接指向目录而非文件：{raw_target}")
                    elif resolved.stat().st_size == 0:
                        errors.append(f"{rel_str}:L{idx} 链接指向空文件：{raw_target}")
                    elif rel_str == "SKILL.md":
                        referenced_in_skill_md.add(rel_resolved)

            # Also track script/reference mentions inside inline backticks in SKILL.md (for scripts/ invocation)
            if rel_str == "SKILL.md":
                for m in BACKTICK_PATH_RE.finditer(ftxt):
                    cand = unquote(m.group(1)).lstrip("./")
                    if (skill_dir / cand).is_file():
                        referenced_in_skill_md.add(cand)
                # Also detect script invocations inside fenced code blocks (e.g. scripts/validate_skill.py)
                for m in re.finditer(r"scripts/[A-Za-z0-9_.-]+", ftxt):
                    cand = m.group(0)
                    if (skill_dir / cand).is_file():
                        referenced_in_skill_md.add(cand)

    # Check orphan reference files
    orphan_refs = sorted(set(ref_rel_paths) - referenced_in_skill_md)
    if orphan_refs:
        warnings.append(f"references/ 存在未在 SKILL.md 中引用的孤立文件：{', '.join(orphan_refs)}")

    # Check orphan scripts
    scripts_dir = skill_dir / "scripts"
    if scripts_dir.is_dir():
        script_rels = [
            p.relative_to(skill_dir).as_posix()
            for p in sorted(scripts_dir.rglob("*"))
            if p.is_file() and p.suffix.lower() in {".py", ".sh", ".ps1", ".js", ".ts"}
        ]
        orphan_scripts = sorted(set(script_rels) - referenced_in_skill_md)
        if orphan_scripts:
            warnings.append(f"scripts/ 存在未在 SKILL.md 中提及的孤立脚本：{', '.join(orphan_scripts)}")

    # 6. Optional full-tree cross-client junction/copy verification
    if check_junction is not None:
        check_cross_client_sync(skill_dir, check_junction, errors, warnings, info)

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "info": info,
    }


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="校验单个或多个 Skill 目录结构、安全、引用与跨端全树同步")
    parser.add_argument("paths", nargs="+", help="待校验的 Skill 目录路径")
    parser.add_argument(
        "--check-junction",
        type=Path,
        default=None,
        help="可选：校验跨端技能根目录（例如 ~/.claude/skills）下同名 Skill 的全目录树同步状态",
    )
    parser.add_argument("--allow-local", action="store_true", help="仅豁免本机绝对路径告警（不豁免凭据、禁用品牌词与模型硬编码）")
    parser.add_argument("--utility-skill", action="store_true", help="纯文件格式工具类 Skill，免报后台批处理护栏告警")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出完整结果")
    args = parser.parse_args()

    results = []
    any_error = False
    for raw_p in args.paths:
        res = validate_skill(Path(raw_p).resolve(), args.check_junction, args.allow_local, args.utility_skill)
        results.append(res)
        if not res["ok"]:
            any_error = True

    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        for res in results:
            name = res["info"].get("name") or Path(str(res["info"]["skill_dir"])).name
            status = "PASS" if res["ok"] else "FAIL"
            lines = res["info"].get("body_non_empty_lines", "?")
            refs = len(res["info"].get("reference_files", []))
            sync = res["info"].get("sync_mode", "-")
            print(
                f"[{status}] {name} (正文有效行={lines}, references={refs}, sync={sync}, "
                f"errors={len(res['errors'])}, warnings={len(res['warnings'])})"
            )
            for e in res["errors"]:
                print(f"  ERROR: {e}")
            for w in res["warnings"]:
                print(f"  WARN : {w}")

    return 1 if any_error else 0


if __name__ == "__main__":
    sys.exit(main())
