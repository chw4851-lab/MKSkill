"""Topic-specific evidence, evaluated only in an authorized foreground task."""
from datetime import date, datetime, timezone
import re

import mk_tx as tx
from sources import PRIVATE, stamp

NEED = "需核同一对象的本人明确决定、可信后续修订或注明生效时间的已确认主档。"
DECISIVE = {"decision", "withdrawn", "rejected"}
UNCERTAIN = re.compile(r"转发|转述|据说|听说|建议|草稿|未批|未确认|未决定|待定|待确认|提议|假设|代拟|"
                       r"\b(forwarded|suggestion|draft|proposed|unconfirmed)\b", re.I)


def check(ok):
    tx.require(ok, "unresolved evidence")


def clean(text, limit):
    return (isinstance(text, str) and text == text.strip() and 0 < len(text) <= limit
            and not PRIVATE.search(text) and not re.search(r"[\x00-\x1f<>\[\]\x60]", text))


def pointer(e):
    return {k: e[k] for k in ("id", "time", "edited", "source", "at", "rev")}


def later(e, ref):
    if not e["time"] or not ref["time"]:
        return False
    if e["id"] == ref["id"]:
        return (e["time"] == ref["time"] and e["edited"] is not None
                and e["edited"] > (ref["edited"] or ref["time"]))
    previous = max(ref["time"], ref["edited"] or ref["time"])
    if len(e["time"]) == 10 or len(previous) == 10:
        return e["time"][:10] > previous[:10]
    return e["time"] > previous


def remember(db, labels, group):
    check(set(labels) == {"topic", "options"})
    topic, options = labels["topic"], labels["options"]
    check(clean(topic, 80) and isinstance(options, list) and 2 <= len(options) <= 4
          and all(clean(o, 48) for o in options) and len(set(options)) == len(options))
    prior = db["facts"].get(topic)
    issues = db.setdefault("disputes", {})
    check(len(group) >= 2 or prior or topic in issues)
    case = issues.setdefault(topic, dict(options=[], refs={}))
    for e in group:
        check(e["role"] == "user" and not e.get("legacy_block") and clean(str(e["at"]), 180))
        check(not any(e["text"].strip() in label for label in [topic, *options]))
        check(not prior or not later(prior, e))
        ref = pointer(e)
        case["refs"][e["rev"]] = ref
    case["options"] = list(dict.fromkeys(case["options"] + options))
    check(len(case["options"]) <= 6)


def decisive(event, item, basis):
    check(basis in {"owner", "current", "master"} and item["kind"] in DECISIVE)
    check(event["role"] == "user" and event["time"] and not event.get("conflict"))
    check(not UNCERTAIN.search(event.get("text", "")))
    check(not event["edited"] or event["edited"] >= event["time"])
    check((event["edited"] or event["time"]) <= now())
    if basis == "owner":
        check(not event.get("daily_match") and event["text"].strip() not in item["summary"])


def close(db, event, item, basis):
    topic = item["topic"]
    case = db["disputes"][topic]
    decisive(event, item, basis)
    refs = list(case["refs"].values())
    if topic in db["facts"]:
        refs.append(db["facts"][topic])
    if basis == "current":
        # An explicit present-day decision may replace undated history, never future evidence.
        check(all(not t or event["time"] > t for r in refs for t in (r["time"], r["edited"])))
    else:
        check(all(later(event, r) for r in refs))
    for rev in case["refs"]:
        receipt = db["seen"][rev]
        # A 0.5.0 receipt always held just one dispute.
        states = receipt.setdefault("topics", {topic: "disputed"})
        check(states.get(topic) == "disputed")
        states[topic] = "resolved"
        receipt.setdefault("resolutions", {})[topic] = event["rev"]
        if "disputed" not in states.values():
            receipt["status"] = "resolved"
            if len(receipt["resolutions"]) == 1:
                receipt["resolved_by"] = event["rev"]
    db["facts"][topic] = dict(item, **pointer(event), fingerprint=event["fingerprint"], basis=basis)
    del db["disputes"][topic]


def describe(topic, case):
    lines = ["", "## " + topic + "（待核，旧结论暂不可据此执行）",
             "说法有分歧：" + " / ".join(case["options"]), NEED]
    if case.get("asked"):
        lines.append("已有关键询问记录，尚未确认。仍需核证，勿重复催问或据此执行。")
    for _, r in sorted(case["refs"].items()):
        lines.append(f'原件 SHA256 {r["source"]} ｜ 定位 {r["at"]} ｜ 版本 {r["rev"]} ｜ '
                     f'发生 {r["time"] or "未知"} ｜ 修订 {r["edited"] or "未知"}')
    return lines


def master(root, name, number, independent=False):
    check((name.startswith("项目/") or independent and not any(x.startswith(".") for x in name.split("/"))) and name.endswith(".md") and clean(name, 150)
          and number and number > 0)
    data = tx.read(tx.safe(root, name))
    line = data.decode("utf8").splitlines()[number-1]
    # No mtime inference. Bare calendar dates cannot prove order within that day.
    dates = re.findall(r"\d{4}-\d\d-\d\d(?:[T ]\d{2}:\d{2}(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2}))?", line)
    check(len(dates) == 1 and not PRIVATE.search(line) and not UNCERTAIN.search(line))
    when = dates[0]
    if len(when) == 10:
        check(date.fromisoformat(when) <= datetime.now(timezone.utc).date())
    else:
        when = stamp(when)
        check(when and when <= now())
    return tx.digest(data), when, line


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def settle(db, topic, item, master_data, location):
    basis = "master" if master_data else "current"
    check(set(item) == {"topic", "kind", "summary", "basis"} and item.pop("basis") == basis
          and item["topic"] == topic and clean(item["summary"], 500))
    if master_data:
        source, when, line = master_data
        check(line.strip() and line.strip() not in item["summary"]
              and all(part in location or part in line for part in topic.split("·")))
    else:
        when = now()
        source = tx.digest(tx.encode([db["vault"], when, item]))
    rev = tx.digest(tx.encode([source, location, topic]))
    event = dict(role="user", time=when, edited=None, id=rev, rev=rev,
                 source=source, at=location, fingerprint=rev)
    close(db, event, item, basis)
