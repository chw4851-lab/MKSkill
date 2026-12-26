#!/usr/bin/env python3
"""Read-only privacy-safe audit tool comparing local vault managed rules against official vault-template."""
from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TEMPLATE = REPO_ROOT / "skills" / "vault-maintain" / "assets" / "vault-template"
PRIVATE_PATTERNS = [
    ("abs_path", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:\\|/(?:Users|home)/[A-Za-z0-9._-]+/")),
    ("money_amount", re.compile(r"[￥¥$]\s*\d|\d+(?:\.\d+)?\s*(?:万元|元|k/月)")),
    ("credential", re.compile(r"(?:^-----BEGIN [A-Z0-9 ]+-----$|(?:sk-|gh[pousr]_|AKIA)[A-Za-z0-9_-]{12,}|Bearer\s+[A-Za-z0-9._-]{16,})")),
]


def harvest_personal_terms(vault: Path, taboo_file: Path | None) -> list[str]:
    terms: set[str] = set()
    for folder_name in ("项目", "人脉", "经历库"):
        d = vault / folder_name
        if d.is_dir():
            for child in d.iterdir():
                stem = child.stem.strip()
                if 2 <= len(stem) <= 20 and stem not in ("MKSkill", "README", "00_人脉索引", "索引"):
                    terms.add(stem)
    if taboo_file:
        if not taboo_file.is_file():
            raise SystemExit(f"错误：指定的禁词文件不存在：{taboo_file}")
        for line in taboo_file.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s and not s.startswith("#") and 2 <= len(s) <= 20 and not any(c in s for c in ("|", "：", "。", "http")):
                terms.add(s)
    return sorted(terms)


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="只读审计：比对本地工作库受管规则与公开模板差异（默认脱敏不吐原文）")
    parser.add_argument("vault", help="开发者本地个人工作库根目录")
    parser.add_argument("--template", default=str(DEFAULT_TEMPLATE), help="公开仓模板根目录")
    parser.add_argument("--taboo-file", default=None, help="可选：额外敏感词文件路径")
    parser.add_argument("--local-review-file", default=None, help="可选：将完整本地审阅 diff 写入公开仓之外的本地文件")
    args = parser.parse_args()

    vault = Path(args.vault).expanduser().resolve()
    tmpl = Path(args.template).expanduser().resolve()
    meta_path = tmpl / "template-meta.json"
    if not vault.is_dir() or not meta_path.is_file():
        print("错误：找不到本地工作库目录或模板清单。", file=sys.stderr)
        return 1

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    managed_files = list(meta.get("managed_files", []))
    terms = harvest_personal_terms(vault, Path(args.taboo_file).expanduser() if args.taboo_file else None)

    changed: list[dict] = []
    risk_locations: list[dict] = []
    review_chunks: list[str] = []

    for rel in managed_files:
        lf = vault / rel
        tf = tmpl / rel
        l_lines = lf.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if lf.is_file() else []
        t_lines = tf.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if tf.is_file() else []
        if l_lines == t_lines:
            continue
        diff_lines = list(difflib.unified_diff(t_lines, l_lines, fromfile=f"official/{rel}", tofile=f"local/{rel}"))
        added_lines = [dl[1:] for dl in diff_lines if dl.startswith("+") and not dl.startswith("+++")]
        changed.append({"file": rel, "added_lines": len(added_lines)})
        review_chunks.append("".join(diff_lines))
        for idx, body in enumerate(added_lines, 1):
            for kind, pat in PRIVATE_PATTERNS:
                if pat.search(body):
                    risk_locations.append({"file": rel, "added_line_index": idx, "kind": kind})
            for term in terms:
                if term in body:
                    risk_locations.append({"file": rel, "added_line_index": idx, "kind": "personal_term"})

    review_written = None
    if args.local_review_file:
        out_path = Path(args.local_review_file).expanduser().resolve()
        try:
            out_path.relative_to(REPO_ROOT.resolve())
            raise SystemExit("错误：本地审阅 diff 文件严禁写入公开仓目录内")
        except ValueError:
            pass
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text("\n".join(review_chunks), encoding="utf-8")
        review_written = str(out_path)

    has_risk = len(risk_locations) > 0
    print(json.dumps({
        "ok": not has_risk,
        "read_only": True,
        "harvested_personal_terms": len(terms),
        "audited_managed_files": managed_files,
        "changed_files": changed,
        "risk_count": len(risk_locations),
        "risk_locations": risk_locations[:50],
        "local_review_file": review_written,
        "notice": "默认仅报告文件位置与风险类型，不回显私密原文；回流公开仓前须人工泛化确认。",
    }, ensure_ascii=False, indent=2))
    return 2 if has_risk else 0


if __name__ == "__main__":
    raise SystemExit(main())
