"""Read only explicit, local, regular inputs. No discovery or embedded I/O."""
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import evidence
from mk_tx import digest, encode, linked, read, require, safe

# Defense in depth. Semantic exclusion and reader checks still belong to the caller.
PRIVATE = re.compile(r"不(?:要|准)?(?:记|留存|保存|入库)|仅供本次|禁止记录|撤回授权|暂停记录|只读|do not (?:save|remember)|"
                     r"密码|密钥|验证码|bearer\s|sk-[\w-]{12,}|(?:password|token|api[_ -]?key)\s*[:=]|PRIVATE KEY", re.I)
CAP = 128 * 1024**2


def stamp(t):
    try:
        if type(t) in (int, float):
            d = datetime.fromtimestamp(t, timezone.utc)
        else:
            d = datetime.fromisoformat(t.replace("Z", "+00:00"))
        if d.tzinfo:
            return d.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, TypeError, AttributeError, OverflowError, OSError):
        pass


def identifier(value):
    return isinstance(value, str) and bool(value.strip())


def branch(c):
    tree = c["mapping"]
    require(isinstance(tree, dict) and tree, "tree")
    key = c.get("current_node")
    if key is None:
        parents = {n.get("parent") for n in tree.values()}
        leaves = set(tree) - parents
        require(len(leaves) == 1, "ambiguous")
        key, = leaves
    path, seen = [], set()
    while key is not None:
        require(key in tree and key not in seen, "broken")
        seen.add(key)
        node = tree[key]
        require(node.get("id", key) == key and "parent" in node, "node")
        require(re.fullmatch(r"[a-zA-Z0-9_.:-]+", key) and not PRIVATE.search(key), "unsafe id")
        path.append((key, node.get("message")))
        key = node["parent"]
    require(path and (c.get("current_node") is not None or len(path) == len(tree)), "branch")
    return list(reversed(path)), len(tree) - len(path)


def scan(sources):
    events, issues, blocked, counts, files = {}, [], set(), Counter(), {}
    location = ""

    def gap(reason, at="", n=1):
        issues.append([location, at, reason, n])
        counts[reason] += n

    def add(kind, sid, mid, role, when, text, at, edited=None):
        if role not in ("user", "assistant"):
            gap("unknown_role", at)
            return
        if PRIVATE.search(str(at)) or not re.fullmatch(r"[a-zA-Z0-9_./:-]+", str(at)):
            gap("unsafe_identifier")
            return
        if not identifier(sid) or not identifier(mid):
            gap("unknown_identity", at)
            return
        if not identifier(text):
            gap("no_text", at)
            return
        session = digest(encode([kind, sid]))
        if PRIVATE.search(text):
            blocked.add(session)
            gap("restricted", at)
            return
        when, edited = stamp(when), stamp(edited)
        if not when:
            gap("unknown_time", at)
        key = digest(encode([kind, sid, mid]))
        body = evidence.fingerprint(role, when, text)
        version = digest(encode([key, body, edited]))
        if version in events:
            gap("duplicate", at)
            return
        events[version] = dict(id=key, rev=version, fingerprint=body, session=session,
                               source=files[location], at=at, role=role, time=when,
                               edited=edited, text=text)

    def chat(data):
        rows = json.loads(data)
        require(isinstance(rows, list), "format")
        if not rows:
            gap("empty")
        for i, c in enumerate(rows):
            try:
                path, inactive = branch(c)
                sid = c.get("conversation_id") or c.get("id")
                if inactive:
                    gap("off_branch", str(i), inactive)
                for key, m in path:
                    if m is None:
                        continue
                    at = f"{i}/mapping/{key}"
                    role = m["author"]["role"]
                    if (role in ("system", "tool", "developer") or
                            m.get("recipient") not in (None, "all") or
                            (m.get("metadata") or {}).get("is_visually_hidden_from_conversation")):
                        gap("non_dialogue", at)
                        continue
                    parts = m["content"]["parts"]
                    require(isinstance(parts, list), "parts")
                    if any(not isinstance(x, str) for x in parts) or (m.get("metadata") or {}).get("attachments"):
                        gap("attachment_unread", at)
                    add("chatgpt", sid, m.get("id") or key, role, m.get("create_time"),
                        "\n".join(x for x in parts if isinstance(x, str)), at, m.get("update_time"))
            except (ValueError, TypeError, KeyError, AttributeError):
                gap("unsupported_or_broken_tree", str(i))

    def rollout(data):
        sid, found, occurrences = None, False, Counter()
        for i, line in enumerate(data.splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                p = row["payload"]
                if row["type"] == "session_meta":
                    sid = None
                    sid = p.get("id")
                elif row["type"] == "response_item" and p.get("type") == "message":
                    found = True
                    role = p.get("role")
                    if role in ("developer", "system", "tool"):
                        gap("non_dialogue", i)
                        continue
                    parts = p["content"]
                    texts = [v["text"] for v in parts if v.get("type") in ("input_text", "output_text")]
                    if len(texts) != len(parts):
                        gap("attachment_unread", i)
                    t = row.get("timestamp")
                    # Rollouts often omit message ids. Use stable per-instant ordinal, not file offset.
                    slot = (stamp(t), role)
                    occurrences[slot] += 1
                    mid = p.get("id") or (json.dumps([*slot, occurrences[slot]]) if slot[0] else None)
                    add("codex", sid, mid, role, t, "\n".join(texts), i)
                else:
                    counts["other_records"] += 1
            except (TypeError, ValueError, KeyError, AttributeError):
                gap("damaged_line", i)
        if not found:
            gap("unsupported_or_empty")

    for name in sources:
        location = str(name)
        try:
            require(not str(name).startswith(("//", "\\\\")), "local")
            root = Path(name).absolute()
            require(not any(linked(parent) for parent in reversed(root.parents)), "linked ancestor")
            require(root == root.resolve() and not linked(root) and ".." not in root.parts
                    and not str(root).startswith("\\\\"), "unsafe source")
            paths = sorted(root.iterdir()) if root.is_dir() else [root]
            if not paths:
                gap("empty")
            for path in paths:
                location = str(path)
                try:
                    safe(path.parent, path.name)
                    if path.suffix.lower() not in (".json", ".jsonl") or not path.is_file():
                        gap("unsupported_or_missing")
                        continue
                    if path.stat().st_size > CAP:
                        gap("over_limit")
                        continue
                    raw = read(path)
                    files[location] = digest(raw)
                    (rollout if path.suffix.lower() == ".jsonl" else chat)(raw.decode("utf-8-sig"))
                except (ValueError, OSError, TypeError, AttributeError, RecursionError, OverflowError):
                    gap("unreadable_or_invalid")
        except (ValueError, OSError, RuntimeError):
            gap("unsafe_or_missing")
    for rev, e in list(events.items()):
        if e["session"] in blocked:
            del events[rev]
            counts["session_withheld"] += 1
    variants = Counter(e["id"] for e in events.values())
    for e in events.values():
        if variants[e["id"]] > 1:
            e["conflict"] = True
    return events, dict(files=files, counts=counts, issues=issues)
