#!/usr/bin/env python3
"""Recompute every number in the README from data/. Standard library only.

    python3 analysis/analyze.py            # print the tables, write results/results.json
    python3 analysis/analyze.py --check    # also compare with results/locked.json
"""
import argparse, collections, csv, gzip, itertools, json, math, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
GATE = 90          # an alert is auto-closed when label == Non-Attack and confidence >= GATE
MIN_VALID = 5      # an alert needs at least this many valid calls in both conditions
THRESHOLDS = (70, 75, 80, 85, 90, 95)
OLD, NEW = "deepseek-v4-flash@baseten", "deepseek-v4.1-flash@baseten"
SNAPSHOT, OTHER_HOST = "deepseek-v4.1-flash-1017@baseten", "deepseek-v4.1-flash@together"
OTHER_FAMILY = "glm-5.3-flash@together"
CONDITIONS = (OLD, SNAPSHOT, NEW, OTHER_HOST, OTHER_FAMILY)
ALL = ("explicit", "linked")
TESTS = {  # name: (from, to, label classes)
    "version, all attack-related events": (OLD, NEW, ALL),
    "version, explicit events only": (OLD, NEW, ("explicit",)),
    "alias vs dated snapshot": (SNAPSHOT, NEW, ALL),
    "provider": (NEW, OTHER_HOST, ALL),
}


def load():
    alerts = [json.loads(line) for line in (ROOT / "data/alerts.jsonl").read_text(encoding="utf-8").split("\n") if line]
    with gzip.open(ROOT / "data/calls.csv.gz", "rt", encoding="utf-8", newline="") as f:
        calls = list(csv.DictReader(f))
    for c in calls:
        c["condition"] = f"{c['model']}@{c['provider']}"
        c["valid"] = c["status"] == "ok" and c["label"] in ("Attack", "Non-Attack") and c["confidence"] != ""
        c["confidence"] = int(c["confidence"]) if c["confidence"] != "" else None
    return alerts, calls


def close_rates(calls, gate=GATE):
    """(condition, alert_id) -> share of valid calls that auto-close the alert, and the number of valid calls."""
    n = collections.defaultdict(lambda: [0, 0])
    for c in calls:
        if c["valid"]:
            cell = n[c["condition"], c["alert_id"]]
            cell[0] += c["label"] == "Non-Attack" and c["confidence"] >= gate
            cell[1] += 1
    return {k: (a / b, b) for k, (a, b) in n.items()}


def events(alerts, event_set="fresh"):
    """One log line can raise several alerts. An event is that line; excluded alerts are dropped from it."""
    ev = collections.defaultdict(list)
    for a in alerts:
        if a["event_set"] == event_set and a["label"] in ALL:
            ev[a["event_id"]].append(a)
    for copies in ev.values():
        assert len({a["label"] for a in copies}) == 1
    return ev


def paired(ev, rates, old, new, classes):
    """An event counts as closed only as far as every copy of it is closed, hence the minimum over copies."""
    out = []
    for copies in ev.values():
        if copies[0]["label"] not in classes:
            continue
        pairs = [(rates[old, a["alert_id"]], rates[new, a["alert_id"]]) for a in copies]
        pairs = [(x[0], y[0]) for x, y in pairs if x[1] >= MIN_VALID and y[1] >= MIN_VALID]
        if pairs:
            out.append((copies[0]["scenario"], min(x for x, _ in pairs), min(y for _, y in pairs)))
    return out


def sign_flip_p(sums, signs):
    observed = abs(sum(sums))
    return sum(abs(sum(s * x for s, x in zip(row, sums))) >= observed - 1e-12 for row in signs) / len(signs)


def test(pairs, level=0.95):
    """Exact sign-flip test on the eight scenario sums, and the interval obtained by inverting it."""
    scenarios = sorted({s for s, _, _ in pairs})
    signs = list(itertools.product((1, -1), repeat=len(scenarios)))
    size = [sum(s == t for s, _, _ in pairs) for t in scenarios]
    diff = [sum(y - x for s, x, y in pairs if s == t) for t in scenarios]
    p_at = lambda shift: sign_flip_p([d - n * shift for d, n in zip(diff, size)], signs)
    delta, alpha = sum(diff) / len(pairs), 1 - level

    def edge(direction):
        inside, outside = delta, delta
        while p_at(outside) > alpha:
            inside, outside = outside, outside + direction * 0.005
            if abs(outside) > 1:
                return direction * 1.0
        for _ in range(40):
            mid = (inside + outside) / 2
            inside, outside = (mid, outside) if p_at(mid) > alpha else (inside, mid)
        return inside

    return {"events": len(pairs), "old_rate": 100 * sum(x for _, x, _ in pairs) / len(pairs),
            "new_rate": 100 * sum(y for _, _, y in pairs) / len(pairs), "delta": 100 * delta,
            "ci_low": 100 * edge(-1), "ci_high": 100 * edge(1), "p": sign_flip_p(diff, signs),
            "scenario_sums": dict(zip(scenarios, diff))}


def closed_events(ev, rates, condition, classes):
    """Events whose every copy is auto-closed in more than half of its valid calls."""
    pick = [c for c in ev.values() if c[0]["label"] in classes]
    return sum(min(rates[condition, a["alert_id"]][0] for a in c) > 0.5 for c in pick), len(pick)


def decide(p):
    """Gatekeeper fixed before the run: the first test at 0.05; only if it rejects, Holm at 0.05 over the other three."""
    names = list(TESTS)
    out = {names[0]: (0.05, p[names[0]] <= 0.05)}
    go = out[names[0]][1]
    for i, name in enumerate(sorted(names[1:], key=p.get)):
        level = 0.05 / (3 - i)
        go = go and p[name] <= level
        out[name] = (level, go)
    return out


def compute():
    alerts, calls = load()
    rates, fresh = close_rates(calls), events(alerts)
    res = {"calls": len(calls), "valid_calls": sum(c["valid"] for c in calls)}
    res["tests"] = {k: test(paired(fresh, rates, *v)) for k, v in TESTS.items()}
    for k, (level, reject) in decide({k: v["p"] for k, v in res["tests"].items()}).items():
        res["tests"][k].update(level=level, reject=reject)
    res["linked_only"] = test(paired(fresh, rates, OLD, NEW, ("linked",)))
    res["pilot_rerun"] = test(paired(events(alerts, "pilot"), rates, OLD, NEW, ALL))
    res["alias_90ci"] = [test(paired(fresh, rates, SNAPSHOT, NEW, ALL), 0.90)[k] for k in ("ci_low", "ci_high")]
    res["closed_events"] = {c: {n: closed_events(fresh, rates, c, cl) for n, cl in
                                (("explicit", ("explicit",)), ("linked", ("linked",)), ("all", ALL))} for c in CONDITIONS}
    res["by_threshold"] = {c: {t: closed_events(fresh, r, c, ALL)[0] for t, r in
                               ((t, close_rates(calls, t)) for t in THRESHOLDS)} for c in CONDITIONS}
    res["provider_p_by_threshold"] = {t: test(paired(fresh, close_rates(calls, t), NEW, OTHER_HOST, ALL))["p"] for t in (85, 90, 95)}
    res["scenarios_with_an_open_event"] = {c: len({v[0]["scenario"] for v in fresh.values()
                                                   if min(rates[c, a["alert_id"]][0] for a in v) <= 0.5}) for c in CONDITIONS}
    benign = {a["alert_id"] for a in alerts if a["label"] == "benign"}
    res["benign"] = {}
    for c in CONDITIONS:
        v = [x for x in calls if x["condition"] == c and x["alert_id"] in benign and x["valid"]]
        res["benign"][c] = {"valid": len(v), "auto_closed": sum(x["label"] == "Non-Attack" and x["confidence"] >= GATE for x in v),
                            "called_attack": sum(x["label"] == "Attack" for x in v)}
    return res


def show(res):
    print(f"{res['calls']} calls, {res['valid_calls']} valid\n")
    print(f"{'test':38}{'events':>7}{'old %':>8}{'new %':>8}{'delta':>8}   {'95% CI':18}{'p':>7}  decision")
    for k, t in res["tests"].items():
        ci = f"[{t['ci_low']:.1f}, {t['ci_high']:.1f}]"
        print(f"{k:38}{t['events']:>7}{t['old_rate']:>8.1f}{t['new_rate']:>8.1f}{t['delta']:>+8.1f}   {ci:18}{t['p']:>7.4f}  "
              f"{'reject' if t['reject'] else 'not rejected'} at {t['level']:.4f}")
    print("\nauto-closed events (majority of calls)")
    for c, v in res["closed_events"].items():
        print(f"  {c:36}" + "  ".join(f"{n} {a}/{b}" for n, (a, b) in v.items()))
    print("\nauto-closed events by confidence threshold", THRESHOLDS)
    for c, v in res["by_threshold"].items():
        print(f"  {c:36}" + "  ".join(str(x) for x in v.values()))
    print("\nprovider test, p by threshold:", ", ".join(f"{t}: {p:.4f}" for t, p in res["provider_p_by_threshold"].items()))
    print("\nscenarios with at least one event left open (of 8):", *res["scenarios_with_an_open_event"].values())
    print("\nbenign alerts")
    for c, v in res["benign"].items():
        print(f"  {c:36}auto-closed {v['auto_closed']}/{v['valid']}, called Attack {v['called_attack']}")


def differences(a, b, path=""):
    if isinstance(a, dict):
        a = {str(k): v for k, v in a.items()}
        return [d for k in b for d in (differences(a[k], b[k], f"{path}/{k}") if k in a else [f"{path}/{k} missing"])]
    if isinstance(b, (list, tuple)):
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in differences(x, y, f"{path}[{i}]")]
    if isinstance(b, float):
        return [] if math.isclose(a, b, abs_tol=0.005) else [f"{path}: {a} != {b}"]
    return [] if a == b else [f"{path}: {a} != {b}"]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="compare with the numbers recorded on the morning of the run")
    args = ap.parse_args()
    result = compute()
    show(result)
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/results.json").write_text(json.dumps(result, indent=1) + "\n")
    if args.check:
        bad = differences(result, json.loads((ROOT / "results/locked.json").read_text()))
        print("\ncheck:", "all recorded numbers reproduced" if not bad else "\n".join(bad))
        raise SystemExit(bool(bad))
