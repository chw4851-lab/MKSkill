"""Pure comparisons for two independent consumers. Never writes or reads a channel."""
import hashlib
import json


def fingerprint(role, time, text):
    data = json.dumps([role, time, text], ensure_ascii=False, indent=2) + "\n"
    return hashlib.sha256(data.encode()).hexdigest()


def ordered(events):
    return sorted(events, key=lambda e: (e["time"] is None, e["time"] or ""))


def reconcile(facts, event, item):
    """Only verified, time-ordered evidence can supersede an earlier reading."""
    topic = item["topic"]
    old = facts.get(topic)
    edited = event["edited"]
    if not event["time"] or (edited and edited < event["time"]):
        return "conflict"
    result = "filed"
    if old:
        same_message = event["id"] == old["id"]
        if same_message and old["time"] != event["time"]:
            return "conflict"
        if old["time"] > event["time"]:
            return "older"
        if old["time"] == event["time"]:
            same_fact = old["kind"] == item["kind"] and old["summary"] == item["summary"]
            previous = old["edited"] or old["time"]
            if not same_message or not edited or edited == previous:
                return "duplicate" if same_fact else "conflict"
            if edited < previous:
                return "older"
            # A later confirmation advances provenance even if the conclusion is unchanged.
            if same_fact:
                result = "refreshed"
    facts[topic] = {**item, **{k: event[k] for k in
                    ("id", "rev", "fingerprint", "time", "edited", "source", "at")}}
    return result


def match(events, known):
    return {e["rev"] for e in events if e["fingerprint"] in known and e["time"]}


if __name__ == "__main__":
    # Caller supplies only approved normalized events and known fingerprints.
    import sys
    data = json.load(sys.stdin)
    print(json.dumps(sorted(match(ordered(data["events"]), set(data["known"])))))
