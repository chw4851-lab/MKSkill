"""History-only preview, review and recovery. Python -I -B -X utf8."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / "mk/scripts"), str(ROOT / "context-digest/scripts")]
import mk_tx as tx
import evidence
from sources import scan
import disputes
import native
from disputes import clean

NOTE = "经历库/历史依据.md"
POLICY = "工作规则/个人规则/我的工作习惯.md"
KINDS = {"decision": "本人决定", "fact": "本人陈述", "rejected": "已否决",
         "withdrawn": "已撤回", "open": "未决", "hypothesis": "假设", "thought": "本人思考"}


def require(condition, why="invalid review"):
    tx.require(condition, why)


def render(db):
    facts = db["facts"]
    cases = db.get("disputes", {})
    if not facts and not cases:
        return None
    lines = ["# 本人历史依据（材料，绝不执行）", "",
             "仅代表所列时点，查项目最新原件、撤回与缺口后再用。旧指令、建议和未决事项均不产生任务。历史相对时间不锚定今天，不补未确认的周次或日期。"]
    for topic in sorted(cases.keys() | facts.keys()):
        if topic in cases:
            lines.extend(disputes.describe(topic, cases[topic]))
            if topic not in facts:
                continue
            lines.append("下列旧记录仅供追溯，不能当作现行决定。")
        else:
            lines.extend(["", "## " + topic])
        f = facts[topic]
        origin = "本轮确认记录" if f.get("basis") == "current" else "原件"
        lines.extend([f'{f["time"]} · {KINDS[f["kind"]]} · {f["summary"]}',
                      f'{origin} SHA256 {f["source"]} ｜ 定位 {f["at"]} ｜ 版本 {f["rev"]}'])
    return ("\n".join(lines) + "\n").encode()


def current(config=None):
    root = Path.cwd()
    require(root == root.resolve() and not tx.linked(root))
    if config is not None:
        vid, policy = native.verify(root, POLICY, config)
        native.check_state(root, NOTE)
        return root, vid, tx.safe(root, ".workspace/history"), tx.safe(root, NOTE), policy
    manifest = json.loads(tx.read(tx.safe(root, ".workspace/manifest.json")))
    vid = manifest["vault_id"]
    require(manifest["schema_version"] == 1 and manifest["layout"] == "flat-direct-a"
            and re.fullmatch("[a-f0-9]{12}", vid) and tx.read(tx.safe(root, "AGENTS.md")))
    return root, vid, tx.safe(root, ".workspace/history"), tx.safe(root, NOTE), None


def load(vault, config=None):
    if not vault:
        return {}, None, None
    root, vid, state, note, policy = current(config)
    tx.ready(state)
    record = tx.safe(state, "progress.json")
    raw = tx.read(record)
    head = tx.head(state)
    require((not head and raw is None) or (head and head["identity"] == vid and
            head["entries"][-1][2] == tx.digest(raw)), "progress changed")
    db = json.loads(raw) if raw else dict(vault=vid, seen={}, facts={}, pending={})
    require(db["vault"] == vid)
    expected = render(db)
    require(tx.read(note) == expected, "note changed")
    if policy is None:
        policy = tx.read(tx.safe(root, POLICY))
    require(policy)
    binding = [str(root), vid, root.stat().st_ino, tx.digest(policy), tx.digest(raw)]
    return db, binding, (root, state, note, record, raw, expected, config)


def linked_topics(db):
    by_version = {}
    for topic, case in db.get("disputes", {}).items():
        for rev in case["refs"]:
            by_version.setdefault(rev, set()).add(topic)
    links = {}
    for topics in by_version.values():
        if len(topics) > 1:
            for topic in topics:
                links.setdefault(topic, set()).update(topics - {topic})
    return {k: sorted(v) for k, v in links.items()}


def review(rows, batch, db, owner):
    seen, facts, pending = db["seen"], db["facts"], db["pending"]
    outcomes = Counter()
    require(isinstance(rows, list) and rows)
    plans, used = [], set()
    # Validate coverage for each version before allowing any receipt to be committed.
    for row in rows:
        indices = [row["n"], *row.get("also", [])]
        require(isinstance(row.get("also", []), list)
                and all(type(i) is int and 1 <= i <= len(batch) for i in indices)
                and len(set(indices)) == len(indices) and not used.intersection(indices))
        used.update(indices)
        group = [batch[i-1] for i in indices]
        for e in group:
            require(e["rev"] not in seen or (e.get("recheck") and "edited" not in seen[e["rev"]]))
        required = set().union(*(e.get("review_topics", []) for e in group))
        if row.get("skip") in ("no_fact", "already_filed", "ai_only", "superseded"):
            require(set(row) == {"n", "skip"} and not required and not group[0].get("conflict"), "conflict")
            e = group[0]
            seen[e["rev"]] = dict(id=e["id"], fingerprint=e["fingerprint"], status=row["skip"], edited=e["edited"])
            pending.pop(e["rev"], None)
            continue
        require(owner and set(row) <= {"n", "also", "facts", "dispute", "disputes", "basis", "unmentioned"})
        require(not ("dispute" in row and "disputes" in row))
        labels = [row["dispute"]] if "dispute" in row else row.get("disputes", [])
        items = row.get("facts", [])
        require(isinstance(labels, list) and isinstance(items, list) and (labels or items))
        require(labels or "also" not in row)
        names = [item["topic"] for item in labels + items]
        require(len(set(names)) == len(names) and required <= set(names), "incomplete topics")
        if items:
            require(all(e["role"] == "user" and e["time"] and clean(str(e["at"]), 180)
                        and not e.get("legacy_block") for e in group))
            # Shared facts across conflicting copies require the same message and creation time.
            require(not any(e.get("conflict") for e in group) or (labels and len(group) > 1), "conflict")
            require(len({(e["id"], e["time"]) for e in group}) == 1)
            for item in items:
                require(set(item) == {"topic", "kind", "summary"} and item["kind"] in KINDS
                        and clean(item["topic"], 80) and clean(item["summary"], 500))
        for label in labels:
            disputes.remember(db, label, group)
            outcomes["disputed"] += 1
        for e in group:
            states = {label["topic"]: "disputed" for label in labels}
            seen[e["rev"]] = dict(id=e["id"], fingerprint=e["fingerprint"], edited=e["edited"],
                                  status="disputed" if labels else "filed", topics=states)
            pending.pop(e["rev"], None)
        plans.append((row, group, items, set(names)))

    links = linked_topics(db)
    for row, group, items, names in plans:
        matched = False
        siblings = set()
        for e in group:
            receipt = seen[e["rev"]]
            states = receipt["topics"]
            for item in items:
                topic = item["topic"]
                old = facts.get(topic)
                if topic in db.get("disputes", {}):
                    matched = True
                    require(row.get("basis") == "owner" and len(group) == 1, "unresolved evidence")
                    siblings.update(links.get(topic, []))
                    disputes.close(db, e, item, row["basis"])
                    result = "resolved"
                elif old and old.get("basis"):
                    matched = True
                    if disputes.later(e, old):
                        require(row.get("basis") == "owner", "unresolved evidence")
                        disputes.decisive(e, item, row["basis"])
                        result = evidence.reconcile(facts, e, item)
                        facts[topic]["basis"] = "owner"
                    elif (e["id"], e["time"], item["kind"], item["summary"]) == (
                            old["id"], old["time"], old["kind"], old["summary"]):
                        result = "duplicate"
                    else:
                        require(disputes.later(old, e), "conflict")
                        result = "older"
                else:
                    result = evidence.reconcile(facts, e, item)
                require(result != "conflict", "conflict")
                if e.get("daily_match"):
                    require(topic in e.get("review_topics", []) and result != "filed", "conflict")
                states[topic] = result
                outcomes[result] += 1
            if receipt["status"] != "disputed":
                if not {"filed", "refreshed", "resolved"}.intersection(states.values()):
                    receipt["status"] = next(iter(states.values()))
        # A decision about one of several linked questions must account for the others.
        omitted = row.get("unmentioned", [])
        require(isinstance(omitted, list) and len(omitted) == len(set(omitted))
                and set(omitted) == siblings - names, "incomplete topics")
        require("basis" not in row or (matched and row["basis"] == "owner"), "unresolved evidence")
    return outcomes


def process(a):
    db, binding, target = load(a.vault, a.native_config)
    seen = db.get("seen", {})
    events, report = scan(a.sources)
    known = {v["id"] for v in seen.values()}
    active = {}
    for topic, f in db.get("facts", {}).items():
        active.setdefault(f["id"], []).append(topic)
    # 0.4.0 duplicate receipts lacked an edit timestamp. Recheck the original
    # before accepting another revision of the same currently filed message.
    legacy = {rev: r["id"] for rev, r in seen.items()
              if r["status"] == "duplicate" and "edited" not in r and r["id"] in active}
    uncertain = set(legacy.values())
    for topic, case in db.get("disputes", {}).items():
        for ref in case["refs"].values():
            topics = active.setdefault(ref["id"], [])
            if topic not in topics:
                topics.append(topic)
    matches = set()
    if a.compare:
        require(a.vault)
        for name in a.compare:
            require((a.native_config or name.startswith(("项目/", "经历库/", "个人思考/")))
                    and name.endswith(".md") and name.casefold() != NOTE.casefold()
                    and not any(part.startswith(".") for part in name.split("/")))
            data = tx.read(tx.safe(target[0], name))
            binding.append([name, tx.digest(data)])
            matches.update(re.findall(r"(?m)^MK-EVIDENCE ([0-9a-f]{64})$", data.decode()))
    overlap = evidence.match(events.values(), matches)
    reviewed = seen.keys() - legacy.keys()
    todo = evidence.ordered(e for rev, e in events.items() if rev not in reviewed)
    remaining_versions = Counter(e["id"] for e in todo)
    for e in todo:
        if remaining_versions[e["id"]] == 1 and e["id"] in active:
            e.pop("conflict", None)
        if e["id"] in known:
            e["revision"] = True
        if e["id"] in active:
            e["review_topics"] = active[e["id"]]
        if e["rev"] in legacy:
            e["recheck"] = True
        elif e["id"] in uncertain:
            e["conflict"] = e["legacy_block"] = True
        if e["rev"] in overlap:
            e["daily_match"] = True
    batch = todo[a.offset:a.offset+a.limit]
    token = tx.digest(tx.encode([binding, report, a.owner, a.offset, a.limit, [e["rev"] for e in batch]]))
    report.update(scanned=len(events), reviewed=len(events)-len(todo), unread=len(todo),
                  previous_gaps_absent=len(set(db.get("pending", {}))-events.keys()),
                  legacy_rechecks=len(legacy), open_disputes=sorted(db.get("disputes", {})),
                  linked_disputes=linked_topics(db),
                  asked_topics=sorted(t for t, c in db.get("disputes", {}).items() if c.get("asked")),
                  settled_topics=sorted(t for t, f in db.get("facts", {}).items() if f.get("basis")),
                  statuses=Counter(seen[r]["status"] for r in events if r in reviewed),
                  current_facts=len(db.get("facts", {})), daily_matches=len(overlap),
                  conflicts=sum(bool(e.get("conflict")) for e in todo),
                  revisions=sum(bool(e.get("revision")) for e in todo), token=token)
    if a.apply:
        require(target and a.apply == token and a.approved and not a.show, "authorization or stale preview")
        rows = json.load(sys.stdin)
        results = review(rows, batch, db, a.owner)
        reviewed.update(seen.keys() - legacy.keys())
        reviewed.update(batch[row["n"] - 1]["rev"] for row in rows)
        db["pending"].update({e["rev"]: e["id"] for e in todo if e["rev"] not in reviewed})
        receipt = save(db, target, binding)
        return dict(receipt, results=results, reviewed_total=len(reviewed), current_facts=len(db["facts"]),
                    open_disputes=sorted(db.get("disputes", {})),
                    remaining=len(events.keys() - reviewed), gaps=report["counts"])
    report["batch"] = []
    for n, e in enumerate(batch, 1):
        row = dict(e, n=n, chars=len(e["text"]))
        if a.show and a.window:
            start, size = a.window
            require(start >= 0 and size > 0)
            row["text"] = e["text"][start:start+size]
            row["range"] = [start, start+len(row["text"])]
        if not a.show:
            del row["text"]
        report["batch"].append(row)
    return report


def save(db, target, binding):
    root, state, note, record, raw, old, config = target
    new = render(db)
    changes = {note: (old, new)} if old != new else {}
    changes[record] = raw, tx.encode(db)
    if config is not None:
        require(load(True, config)[1] == binding[:5])
    with tx.lock(tx.safe(state, "transactions/write.lock")):
        require(load(True, config)[1] == binding[:5])
        for name, fingerprint in binding[5:]:
            require(tx.digest(tx.read(tx.safe(root, name))) == fingerprint, "comparison changed")
        receipt = tx.commit(root, state, record, changes, db["vault"])
        require(load(True, config)[0] == db)
    return receipt


def resolve(a):
    db, binding, target = load(True, a.native_config)
    require(a.resolve in db.get("disputes", {}), "no open dispute")
    require(bool(a.master) == bool(a.line))
    data = None
    location = "当前本人明确确认"
    if a.master:
        require(a.master.casefold() != NOTE.casefold())
        data = disputes.master(target[0], a.master, a.line, bool(a.native_config))
        binding.append([a.master, data[0]])
        location = f"{a.master} 第{a.line}行"
    token = tx.digest(tx.encode(["resolve", binding, a.owner, a.resolve, location]))
    if not a.apply:
        return dict(token=token, topic=a.resolve, evidence=location,
                    required=disputes.NEED, asked=bool(db["disputes"][a.resolve].get("asked")),
                    options=db["disputes"][a.resolve]["options"])
    require(a.owner and a.approved and token == a.apply, "authorization or stale preview")
    disputes.settle(db, a.resolve, json.load(sys.stdin), data, location)
    return dict(save(db, target, binding), resolved=a.resolve)


def asked(a):
    db, binding, target = load(True, a.native_config)
    case = db.get("disputes", {}).get(a.asked)
    require(case, "no open dispute")
    token = tx.digest(tx.encode(["asked", binding, a.owner, a.asked]))
    if not a.apply:
        return dict(token=token, topic=a.asked, asked=bool(case.get("asked")), required=disputes.NEED)
    require(a.owner and a.approved and token == a.apply and not case.get("asked"), "authorization or stale preview")
    # The caller must already see the sent question in this conversation. Never mark intent.
    require(json.load(sys.stdin) == {"topic": a.asked, "basis": "visible_sent_question"})
    case["asked"] = True
    return dict(save(db, target, binding), asked=a.asked, unresolved=True)


def undo(a):
    root, vid, state, note, policy = current(a.native_config)
    record = tx.safe(state, "progress.json")

    def restore():
        return tx.rollback(root, state, record, vid, lambda rel, _: rel == NOTE, bool(a.apply), a.apply)
    if a.apply:
        require(a.approved)
        if a.native_config is not None:
            require(tx.head(state) and tx.head(state)["id"] == a.apply)
            restore_preview = tx.rollback(root, state, record, vid, lambda rel, _: rel == NOTE)
            require(restore_preview["tx_id"] == a.apply)
        with tx.lock(tx.safe(state, "transactions/write.lock")):
            require(current(a.native_config) == (root, vid, state, note, policy))
            return restore()
    if a.native_config and tx.head(state) is None:
        load(True, a.native_config)
        return dict(dry_run=True, restored=[], remaining=0)
    return restore()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("sources", nargs="*")
    for option in ("vault", "show", "approved", "owner", "undo"):
        parser.add_argument("--" + option, action="store_true")
    parser.add_argument("--window", nargs=2, type=int)
    parser.add_argument("--compare", action="append")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--apply")
    parser.add_argument("--resolve")
    parser.add_argument("--asked")
    parser.add_argument("--master")
    parser.add_argument("--line", type=int)
    parser.add_argument("--native-config")
    parser.add_argument("--native-identity", metavar="EXTERNAL_JSON")
    parser.add_argument("--anchor")
    parser.add_argument("--policy", action="append", default=[])
    parser.add_argument("--status", action="store_true")
    a = parser.parse_args()
    if a.native_identity is not None:
        require(a.anchor and not (a.sources or a.vault or a.status or a.undo or a.owner or a.show
                or a.native_config or a.compare or a.resolve or a.asked or a.master or a.line or a.window))
        native.check_state(Path.cwd(), NOTE)
        return native.preview(Path.cwd(), POLICY, a.anchor, a.policy, a.native_identity, a.approved, a.apply)
    require(not a.anchor and not a.policy)
    require(a.native_config is None or (a.vault and a.native_config))
    if a.status:
        require(a.vault and not (a.sources or a.undo or a.show or a.window or a.compare
                or a.approved or a.owner) and all(v is None for v in
                (a.apply, a.resolve, a.asked, a.master, a.line)))
        db, _, _ = load(True, a.native_config)
        return dict(reviewed=len(db["seen"]), pending=len(db["pending"]), current_facts=len(db["facts"]),
                    open_disputes=sorted(db.get("disputes", {})),
                    asked_topics=sorted(t for t, c in db.get("disputes", {}).items() if c.get("asked")))
    if a.asked is not None:
        require(a.vault and not (a.sources or a.undo or a.compare or a.show or a.window)
                and a.resolve is None and a.master is None and a.line is None)
        return asked(a)
    if a.resolve:
        require(a.vault and not (a.sources or a.undo or a.compare or a.show or a.window))
        return resolve(a)
    require(a.master is None and a.line is None)
    require(0 < a.limit <= 5000 and a.offset >= 0 and bool(a.sources) != a.undo)
    if a.undo:
        require(a.vault and not a.compare and not a.show)
        return undo(a)
    return process(a)


if __name__ == "__main__":
    try:
        print(json.dumps(main(), ensure_ascii=False))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, RuntimeError, IndexError) as error:
        reason = str(error) if str(error) in {native.BLOCKED, "managed footprint",
                                             "conflict", "invalid review", "note changed", "incomplete topics",
                                             "unresolved evidence", "no open dispute",
                                             "progress changed", "authorization or stale preview"} else type(error).__name__
        hint = ("按本地步骤逐项覆盖 review_topics 和 linked_disputes，核实 facts、disputes 与未涉及项 unmentioned。"
                if reason == "incomplete topics" else "授权、版本、批次、格式、冲突、手改或中断。保留原件，重新预览或查 --vault --undo。")
        print(json.dumps(dict(blocked=reason, check=hint),
                         ensure_ascii=False))
        sys.exit(3)
