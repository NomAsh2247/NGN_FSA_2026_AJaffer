#!/usr/bin/env python3
"""Offline TE calculation for the NGN580S FSA report (all output is COMPUTED, not measured).

For each scenario and candidate R1->R3 path it computes:
  cost       = sum of TE metrics of the links on the path (same rule as odl_te_console.py)
  headroom   = min over links of (capacity - reserved)   (the bottleneck, as the console's 'Available')
  util       = max over links of (reserved + demand) / capacity
  fits       = demand <= headroom
  congested  = util >= 90%; warning = 60% <= util < 90%  (same bands as the console's link details)
Decision rule: among paths that fit and stay at or under the 90% threshold, pick the lowest cost
(ties: larger headroom). If none qualifies, report 'no acceptable path'.
Usage: python3 te_scenarios.py [te_dataset_1569.json]
"""
import json, sys

def fmt(bps):
    for unit, s in (("Gbps", 1e9), ("Mbps", 1e6), ("kbps", 1e3)):
        if abs(bps) >= s * 0.9995:
            return f"{bps / s:.3f}".rstrip("0").rstrip(".") + f" {unit}"
    return f"{bps:.0f} bps"

def evaluate(ds, sc):
    links = {l["id"]: l for l in ds["links"]}
    thr = ds["threshold_pct"] / 100.0
    warn = ds.get('warning_pct', 60) / 100.0
    rows = []
    for pname, ids in ds["paths"].items():
        cost = sum(links[i]["te_metric"] for i in ids)
        head, util, tight = None, 0.0, None
        for i in ids:
            cap = links[i]["capacity_bps"]
            res = links[i]["reserved_bps"] + sc["reserved_bps"].get(i, 0)
            h = cap - res
            if head is None or h < head:
                head, tight = h, i
            util = max(util, (res + sc["demand_bps"]) / cap)
        rows.append(dict(path=pname, cost=cost, headroom=head, tight=tight, util=util,
                         fits=sc["demand_bps"] <= head, congested=util >= thr, warning=warn <= util < thr))
    ok = [r for r in rows if r["fits"] and not r["congested"]]
    best = min(ok, key=lambda r: (r["cost"], -r["headroom"])) if ok else None
    return rows, best

def main():
    ds = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "te_dataset_1569.json"))
    print(f"Warning >= {ds.get('warning_pct', 60)}%, congested >= {ds['threshold_pct']}% of reservable bandwidth   [COMPUTED]")
    for sc in ds["scenarios"]:
        rows, best = evaluate(ds, sc)
        print(f"\n{sc['id']}: {sc['name']}  (demand {fmt(sc['demand_bps'])})")
        print(f"  {'path':20s} {'cost':>4s} {'bottleneck':>10s} {'headroom':>11s} {'peak util':>10s}  verdict")
        for r in rows:
            verdict = ("CONGESTED / does not fit" if (r["congested"] or not r["fits"])
                       else "warning" if r["warning"] else "acceptable")
            print(f"  {r['path']:20s} {r['cost']:>4d} {r['tight']:>10s} {fmt(r['headroom']):>11s} "
                  f"{r['util'] * 100:>9.3f}%  {verdict}")
        print("  chosen:", best["path"] if best else "no acceptable path")

if __name__ == "__main__":
    main()
