#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ODL TE console
==============
Interactive RESTCONF front end for OpenDaylight (Karaf 0.20.x). It draws the BGP-LS
topology and the PCEP LSPs, lets the operator plan a path link by link, and creates,
edits and deletes LSPs with add-lsp, update-lsp and remove-lsp.

Run:    python3 odl_te_console.py [--url http://127.0.0.1:8181] [--rib-id NAME] [--insecure]
Needs:  Python 3.9+, the `requests` package, and tkinter (python3-tk on Debian/Ubuntu).

Files written next to this script (paths can be changed with --cache / --audit / --layout):
  odl_te_cache.json    the last fully successful sync (never holds credentials)
  odl_te_audit.log     timestamped record of every RESTCONF request and operator action
  odl_te_layout.json   node positions (drag a node to move it)
"""
from __future__ import annotations

import argparse
import base64
import getpass
import ipaddress
import json
import math
import os
import queue
import random
import re
import struct
import sys
import threading
import time
import traceback
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

try:
    import requests
except ImportError:  # pragma: no cover
    sys.exit("This tool needs the 'requests' package:  pip install requests")

try:
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import messagebox, ttk
except ImportError:  # the logic below stays importable for tests
    tk = None

# ------------------------------------------------------------------------- settings
DEFAULT_URL = "http://127.0.0.1:8181"
TOPOLOGY_ID = "pcep-topology"
BGP_INSTANCE = "global-bgp"
AUTO_SYNC_SECONDS = 60
HTTP_TIMEOUT = 20          # seconds, GET requests
RPC_TIMEOUT = 60           # seconds, add/update/remove-lsp (ODL itself waits ~30 s for the router)
VERIFY_TRIES = 4           # read-backs after a change before giving up
VERIFY_DELAY = 2.0         # seconds between read-backs
SETUP_PRIORITY = 7         # capacity is judged at this setup priority
SEND_LSPA = False          # True adds an LSPA object (setup/hold 7/7) to add and update requests
NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,48}$")
HERE = Path(__file__).resolve().parent


# ------------------------------------------------------------------------- small helpers
def now_iso():
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def clock(ts=None):
    return datetime.fromtimestamp(ts if ts else time.time()).strftime("%H:%M:%S")


def stamp(ts):
    return datetime.fromtimestamp(ts).astimezone().strftime("%Y-%m-%d %H:%M:%S")


def fmt_age(sec):
    sec = max(0, int(sec))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60:02d}s"
    return f"{sec // 3600}h {(sec % 3600) // 60:02d}m"


def fmt_bw(bytes_per_s):
    """Bandwidth values from ODL are bytes/second; show them as bits/second."""
    if bytes_per_s is None:
        return "n/a"
    bits = float(bytes_per_s) * 8.0
    for unit, scale in (("Gbps", 1e9), ("Mbps", 1e6), ("kbps", 1e3)):
        if bits >= scale * 0.9995:
            return f"{bits / scale:.3f}".rstrip("0").rstrip(".") + f" {unit}"
    return f"{bits:.0f} bps"


def mbps_to_bytes(mbps):
    return float(mbps) * 125000.0


def bytes_to_mbps(bps):
    return float(bps) / 125000.0


def f32_from_b64(s):
    try:
        raw = base64.b64decode(s)
        return struct.unpack(">f", raw)[0] if len(raw) == 4 else None
    except Exception:
        return None


def b64_from_f32(v):
    return base64.b64encode(struct.pack(">f", float(v))).decode("ascii")


def ip_from_int(n):
    return str(ipaddress.IPv4Address(int(n)))


def rname(ip):
    """Hostname convention: the last octet of the router's IP, so 10.15.69.1 is R1."""
    return "R" + str(ip).rsplit(".", 1)[-1]


def kget(d, name, default=None):
    """Dict lookup that ignores the YANG module prefix ('mod:name' matches 'name')."""
    if not isinstance(d, dict):
        return default
    if name in d:
        return d[name]
    suffix = ":" + name
    for k, v in d.items():
        if k.endswith(suffix):
            return v
    return default


def kfind(obj, name):
    """Depth-first search for the first key called `name` (module prefix ignored)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == name or k.endswith(":" + name):
                return v
        for v in obj.values():
            r = kfind(v, name)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = kfind(v, name)
            if r is not None:
                return r
    return None


# ------------------------------------------------------------------------- audit log
_SECRET = re.compile(r"pass|secret|token|authorization|credential", re.I)


def redact(o):
    if isinstance(o, dict):
        return {k: ("***" if _SECRET.search(str(k)) else redact(v)) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [redact(v) for v in o]
    return o


class Audit:
    """Append-only, thread-safe, one line per event: timestamp | kind | message | details."""

    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def log(self, kind, message, **details):
        line = f"{now_iso()} | {kind:<7} | {str(message).replace(chr(10), ' ')}"
        details = {k: v for k, v in details.items() if v is not None}
        if details:
            line += " | " + json.dumps(redact(details), default=str, separators=(",", ":"))
        try:
            with self.lock:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except OSError as e:  # never let logging break the tool
            print(f"[audit write failed: {e}]", file=sys.stderr)


# ------------------------------------------------------------------------- RESTCONF client
class Result:
    def __init__(self, ok, status, data, error, elapsed, size=0):
        self.ok, self.status, self.data = ok, status, data
        self.error, self.elapsed, self.size = error, elapsed, size


def describe_http_error(status, data, text):
    if status in (401, 403):
        return f"HTTP {status}: ODL rejected the credentials (check the username and password)"
    errs = kfind(data, "error") if data else None
    if isinstance(errs, list) and errs and isinstance(errs[0], dict):
        e = errs[0]
        parts = [e.get("error-tag"), e.get("error-message"), e.get("error-info")]
        return f"HTTP {status}: " + ": ".join(dict.fromkeys(str(p).strip() for p in parts if p))
    return f"HTTP {status}: {(text or '').strip()[:300] or 'no detail from ODL'}"


class Rest:
    def __init__(self, base_url, user, password, audit, verify=True):
        self.base = base_url.rstrip("/")
        self.user = user
        self.audit = audit
        self.verify = verify
        self.session = requests.Session()
        self.session.auth = (user, password)
        self.session.headers.update({"Accept": "application/json"})
        self.on_result = None  # optional callback(method, path, Result), called from worker threads
        if not verify:
            try:
                requests.packages.urllib3.disable_warnings()
            except Exception:
                pass

    def call(self, method, path, body=None, timeout=HTTP_TIMEOUT):
        url = self.base + path
        t0 = time.time()
        try:
            r = self.session.request(method, url, json=body, timeout=timeout, verify=self.verify)
        except requests.exceptions.Timeout:
            res = Result(False, None, None, f"timed out after {timeout}s waiting for ODL", time.time() - t0)
        except requests.exceptions.RequestException as e:
            msg = str(e)
            why = ("connection refused" if "refused" in msg.lower() else
                   "address not found" if ("getaddrinfo" in msg or "Name or service" in msg) else
                   "TLS error" if "SSL" in msg else type(e).__name__)
            res = Result(False, None, None, f"cannot reach ODL at {self.base} ({why})", time.time() - t0)
        else:
            text, data = r.text or "", None
            if text.strip():
                try:
                    data = r.json()
                except ValueError:
                    data = None
            ok = 200 <= r.status_code < 300
            err = None if ok else describe_http_error(r.status_code, data, text)
            res = Result(ok, r.status_code, data, err, time.time() - t0, len(text))
        self.audit.log(
            "REST", f"{method} {path} -> {res.status if res.status else 'NO-RESPONSE'}",
            user=self.user, elapsed=round(res.elapsed, 3), bytes=res.size or None,
            request=body, error=res.error,
            response=(res.data if (method != "GET" or not res.ok) else None))
        if self.on_result:
            try:
                self.on_result(method, path, res)
            except Exception:
                pass
        return res


def rpc_outcome(res):
    """ODL answers a failed PCEP operation with HTTP 200 and a 'failure' leaf, so check both.
    Returns ('ok' | 'failed' | 'unknown', detail). 'unknown' means the change may have happened."""
    if not res.ok:
        return ("unknown" if res.status is None else "failed"), res.error
    out = kfind(res.data, "output") if res.data else None
    if isinstance(out, dict):
        failure, errs = out.get("failure"), out.get("error")
        if failure or errs:
            detail = f"ODL reported '{failure}'" if failure else "ODL reported a PCEP error"
            if errs:
                detail += " " + json.dumps(errs, separators=(",", ":"))
            if failure == "no-ack":
                detail += " (the router did not acknowledge in time; it may still have acted)"
            return ("unknown" if failure == "no-ack" else "failed"), detail
    return "ok", None


# ------------------------------------------------------------------------- parsing ODL data
def node_ip_from_desc(desc):
    if not isinstance(desc, dict):
        return None
    ospf = kget(desc, "ospf-node")
    if isinstance(ospf, dict) and "ospf-router-id" in ospf:
        return ip_from_int(ospf["ospf-router-id"])
    isis = kget(desc, "isis-node")
    if isinstance(isis, dict) and isis.get("iso-system-id"):
        try:
            return "isis:" + base64.b64decode(isis["iso-system-id"]).hex()
        except Exception:
            return None
    return None


def parse_linkstate(loc_rib):
    """Return (node ids, directed links, prefixes) from the BGP-LS table of a loc-rib."""
    routes = []
    for t in kfind(loc_rib, "tables") or []:
        if "linkstate" in str(t.get("afi", "")):
            routes = kget(kget(t, "linkstate-routes") or {}, "linkstate-route") or []
    nodes, links, prefixes = set(), {}, []
    for r in routes:
        attrs = r.get("attributes") or {}
        if "link-descriptors" in r:
            la = kget(attrs, "link-attributes") or {}
            ld = r["link-descriptors"]
            a = la.get("local-ipv4-router-id") or node_ip_from_desc(r.get("local-node-descriptors"))
            b = la.get("remote-ipv4-router-id") or node_ip_from_desc(r.get("remote-node-descriptors"))
            a_if, b_if = ld.get("ipv4-interface-address"), ld.get("ipv4-neighbor-address")
            if not (a and b and a_if and b_if):
                continue
            unres = [None] * 8
            for u in la.get("unreserved-bandwidth", []) or []:
                p = u.get("priority")
                if isinstance(p, int) and 0 <= p < 8:
                    unres[p] = f32_from_b64(u.get("bandwidth"))
            links[(a_if, b_if)] = {
                "a": a, "b": b, "a_if": a_if, "b_if": b_if,
                "metric": la.get("metric"), "te_metric": la.get("te-metric"),
                "max_bw": f32_from_b64(la.get("max-link-bandwidth")),
                "max_resv": f32_from_b64(la.get("max-reservable-bandwidth")),
                "unres": unres, "admin_group": la.get("admin-group"),
            }
        elif "prefix-descriptors" in r:
            pd = r["prefix-descriptors"]
            owner = node_ip_from_desc(r.get("advertising-node-descriptors"))
            pa = kget(attrs, "prefix-attributes") or {}
            if owner and pd.get("ip-reachability-information"):
                prefixes.append({"node": owner, "prefix": pd["ip-reachability-information"],
                                 "metric": pa.get("prefix-metric")})
        elif "node-descriptors" in r:
            na = kget(attrs, "node-attributes") or {}
            ip = na.get("ipv4-router-id") or node_ip_from_desc(r["node-descriptors"])
            if ip:
                nodes.add(ip)
    return nodes, list(links.values()), prefixes


def parse_bgp_info(data, rib_override=None):
    """ODL's own BGP identity and neighbour state from the openconfig network-instance."""
    protos = kfind(data, "protocol") or []
    chosen = None
    for p in protos:
        if "BGP" in str(p.get("identifier", "")):
            if rib_override is None or p.get("name") == rib_override:
                chosen = p
                break
    if chosen is None:
        return {}
    bgp = kget(chosen, "bgp") or {}
    st = kget(kget(bgp, "global") or {}, "state") or {}
    nbrs = []
    for n in kget(kget(bgp, "neighbors") or {}, "neighbor") or []:
        state = kget(n, "state") or {}
        timers = kget(kget(n, "timers") or {}, "state") or {}
        fams = []
        for f in kget(kget(n, "afi-safis") or {}, "afi-safi") or []:
            fams.append({"name": str(f.get("afi-safi-name", "")).split(":")[-1],
                         "active": kget(kget(f, "state") or {}, "active")})
        nbrs.append({"address": n.get("neighbor-address"), "session": state.get("session-state"),
                     "uptime": timers.get("uptime"), "families": fams})
    return {"rib_id": chosen.get("name"), "router_id": st.get("router-id"), "as": st.get("as"),
            "neighbors": nbrs}


def parse_pcep(topo_json):
    """Return (PCC nodes, LSPs) from the pcep-topology."""
    topo = kget(topo_json, "topology")
    if isinstance(topo, list):
        topo = next((t for t in topo if t.get("topology-id") == TOPOLOGY_ID), topo[0] if topo else {})
    pccs, lsps = [], []
    for n in (topo or {}).get("node", []) or []:
        pcc = kget(n, "path-computation-client")
        if not isinstance(pcc, dict):
            continue
        ip = pcc.get("ip-address") or str(n.get("node-id", "")).split("//")[-1]
        stateful = kget(kget(pcc, "stateful-tlv") or {}, "stateful") or {}
        pccs.append({"ip": ip, "node_id": n.get("node-id"), "state_sync": pcc.get("state-sync"),
                     "update": bool(kget(stateful, "lsp-update-capability")),
                     "initiation": bool(kget(stateful, "initiation"))})
        for rl in kget(pcc, "reported-lsp") or []:
            paths = rl.get("path") or []
            if not paths:
                continue
            best = max(paths, key=lambda p: p.get("lsp-id") or 0)
            lsps.append(parse_lsp(ip, rl.get("name"), best))
    return pccs, lsps


def parse_lsp(head, name, path):
    lsp = kget(path, "lsp") or {}
    tlvs = lsp.get("tlvs") or {}
    ident = tlvs.get("lsp-identifiers") or {}
    v4 = ident.get("ipv4") or {}
    hops = []
    for so in (path.get("ero") or {}).get("subobject", []) or []:
        pfx = kget(so, "ip-prefix")
        if isinstance(pfx, dict) and pfx.get("ip-prefix"):
            hops.append({"ip": str(pfx["ip-prefix"]).split("/")[0], "loose": bool(so.get("loose"))})
        else:
            hops.append({"ip": None, "loose": bool(so.get("loose"))})
    ero_ips = [h["ip"] for h in hops if h["ip"]]
    tail = v4.get("ipv4-tunnel-endpoint-address") or (ero_ips[-1] if ero_ips else None)
    lspa = path.get("lspa") or {}
    bw = f32_from_b64((path.get("bandwidth") or {}).get("bandwidth"))
    return {
        "key": f"{head}|{name}", "head": head, "name": name, "tail": tail,
        "plsp_id": lsp.get("plsp-id"), "tunnel_id": ident.get("tunnel-id"), "lsp_id": path.get("lsp-id"),
        "label": (tlvs.get("path-binding") or {}).get("mpls-label"),
        "delegate": bool(lsp.get("delegate")), "admin": bool(lsp.get("administrative")),
        "operational": lsp.get("operational"), "create": bool(kget(lsp, "create")),
        "setup": lspa.get("setup-priority"), "hold": lspa.get("hold-priority"),
        "bw": bw, "ero": hops,
    }


def pick_attach(odl, prefixes):
    """Which router ODL peers with: the one advertising the subnet of ODL's BGP neighbour address."""
    for nb in odl.get("neighbors", []):
        try:
            addr = ipaddress.ip_address(nb.get("address"))
        except ValueError:
            continue
        best = None
        for pf in prefixes:
            try:
                net = ipaddress.ip_network(pf["prefix"], strict=False)
            except ValueError:
                continue
            if addr in net and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, pf["node"])
        if best:
            return best[1], nb.get("address")
    return None, None


def build_model(bgp, loc_rib, pcep_json, url):
    ls_nodes, links, prefixes = parse_linkstate(loc_rib)
    pccs, lsps = parse_pcep(pcep_json)
    nodes = {}

    def add(ip):
        return nodes.setdefault(ip, {"ip": ip, "name": rname(ip), "prefixes": [], "pcc": None})

    for ip in ls_nodes:
        add(ip)
    for l in links:
        add(l["a"]), add(l["b"])
    for p in pccs:
        add(p["ip"])["pcc"] = p
    for pf in prefixes:
        add(pf["node"])["prefixes"].append({"prefix": pf["prefix"], "metric": pf["metric"]})
    odl = dict(bgp)
    odl["url"] = url
    odl["attach"], odl["attach_if"] = pick_attach(odl, prefixes)
    return {"version": 1, "synced_at": time.time(), "odl": odl, "nodes": nodes,
            "links": links, "prefixes": prefixes, "lsps": lsps}


def empty_model():
    return {"version": 1, "synced_at": None, "odl": {}, "nodes": {}, "links": [], "prefixes": [], "lsps": []}


def fetch_model(rest, rib_override=None):
    """Read everything needed from ODL. Returns (ok, error, model). Nothing is kept on failure."""
    ni = f"/rests/data/openconfig-network-instance:network-instances/network-instance={BGP_INSTANCE}/protocols"
    r1 = rest.call("GET", ni + "?content=nonconfig")
    if not r1.ok:
        return False, f"BGP instance read failed: {r1.error}", None
    try:
        bgp = parse_bgp_info(r1.data, rib_override)
    except Exception as e:
        return False, f"BGP instance data not understood ({e!r})", None
    if not bgp.get("rib_id"):
        return False, "no BGP protocol instance found in ODL (use --rib-id if it has an unusual name)", None
    r2 = rest.call("GET", f"/rests/data/bgp-rib:bgp-rib/rib={quote(bgp['rib_id'], safe='')}/loc-rib?content=nonconfig")
    if not r2.ok:
        return False, f"BGP RIB read failed: {r2.error}", None
    r3 = rest.call("GET", f"/rests/data/network-topology:network-topology/topology={TOPOLOGY_ID}?content=nonconfig")
    if not r3.ok:
        return False, f"PCEP topology read failed: {r3.error}", None
    try:
        return True, None, build_model(bgp, r2.data, r3.data, rest.base)
    except Exception as e:
        rest.audit.log("ERROR", "model build failed", error=repr(e), trace=traceback.format_exc())
        return False, f"ODL data not understood ({e!r}); see the audit log", None


# ------------------------------------------------------------------------- cache / layout files
def save_json_atomic(path, obj):
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load_cache(path, audit):
    try:
        with open(path, "r", encoding="utf-8") as f:
            m = json.load(f)
    except FileNotFoundError:
        audit.log("CACHE", "no cache file yet", path=str(path))
        return None
    except Exception as e:
        audit.log("CACHE", "cache unreadable, ignored", path=str(path), error=repr(e))
        return None
    if not (isinstance(m, dict) and m.get("version") == 1 and all(k in m for k in ("nodes", "links", "lsps"))):
        audit.log("CACHE", "cache has an unexpected format, ignored", path=str(path))
        return None
    audit.log("CACHE", "cache loaded", path=str(path), synced_at=m.get("synced_at"),
              nodes=len(m["nodes"]), links=len(m["links"]), lsps=len(m["lsps"]))
    return m


def commit_cache(model, path, audit):
    """Called only after a fully successful sync. Returns an error string or None."""
    try:
        save_json_atomic(path, model)
        return None
    except OSError as e:
        audit.log("CACHE", "could not write cache", path=str(path), error=repr(e))
        return str(e)


def load_layout(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        return {k: (float(v[0]), float(v[1])) for k, v in d.items()}
    except Exception:
        return {}


def compute_layout(ids, edges, fixed):
    """Small force-directed layout in a 0..1 box. Nodes in `fixed` keep their place."""
    rnd = random.Random(1569)
    initial = not fixed
    pos = {i: list(p) for i, p in fixed.items() if i in ids}
    if not pos and "ODL" in ids:
        pos["ODL"] = [0.07, 0.5]
    free = [i for i in ids if i not in pos]
    for i in free:
        pos[i] = [0.3 + 0.6 * rnd.random(), 0.15 + 0.7 * rnd.random()]
    if not free:
        return {i: tuple(p) for i, p in pos.items()}
    k = math.sqrt(0.55 / max(len(ids), 1))
    temp = 0.12
    names = list(ids)
    for _ in range(250):
        disp = {i: [0.0, 0.0] for i in names}
        for x in range(len(names)):
            for y in range(x + 1, len(names)):
                i, j = names[x], names[y]
                dx, dy = pos[i][0] - pos[j][0], pos[i][1] - pos[j][1]
                d = max(math.hypot(dx, dy), 1e-3)
                f = k * k / d
                disp[i][0] += dx / d * f
                disp[i][1] += dy / d * f
                disp[j][0] -= dx / d * f
                disp[j][1] -= dy / d * f
        for a, b in edges:
            if a in pos and b in pos and a != b:
                dx, dy = pos[a][0] - pos[b][0], pos[a][1] - pos[b][1]
                d = max(math.hypot(dx, dy), 1e-3)
                f = d * d / k
                disp[a][0] -= dx / d * f
                disp[a][1] -= dy / d * f
                disp[b][0] += dx / d * f
                disp[b][1] += dy / d * f
        for i in free:
            dx, dy = disp[i]
            d = max(math.hypot(dx, dy), 1e-9)
            step = min(d, temp)
            pos[i][0] = min(0.93, max(0.20, pos[i][0] + dx / d * step))
            pos[i][1] = min(0.90, max(0.10, pos[i][1] + dy / d * step))
        temp *= 0.985
    if initial:  # first layout: use the whole canvas instead of a tight cluster
        lo_x = 0.38 if "ODL" in ids else 0.12
        xs, ys = [pos[i][0] for i in free], [pos[i][1] for i in free]

        def fit(v, lo, hi, a, b):
            return (a + b) / 2 if hi - lo < 1e-6 else a + (v - lo) * (b - a) / (hi - lo)
        for i in free:
            pos[i][0] = fit(pos[i][0], min(xs), max(xs), lo_x, 0.93)
            pos[i][1] = fit(pos[i][1], min(ys), max(ys), 0.14, 0.86)
    return {i: (p[0], p[1]) for i, p in pos.items()}


# ------------------------------------------------------------------------- topology maths
class Topology:
    """Read-only view over a model dict: lookups, path resolution, costs and capacities."""

    def __init__(self, model):
        self.model = model
        self.nodes = model.get("nodes", {})
        self.links = model.get("links", [])
        self.lsps = model.get("lsps", [])
        self.odl = model.get("odl") or {}
        self.prefixes = model.get("prefixes", [])
        self.dl = {(l["a_if"], l["b_if"]): l for l in self.links}
        self.out = defaultdict(list)
        for l in self.links:
            self.out[l["a"]].append(l)
        self.groups = {}
        for l in self.links:
            ends = sorted((l["a"], l["b"]))
            g = self.groups.setdefault(self.gid(l), {
                "id": self.gid(l), "kind": "te", "a": ends[0], "b": ends[1], "ab": None, "ba": None})
            if l["a"] == g["a"]:
                g["ab"] = l
            else:
                g["ba"] = l
        pairs = defaultdict(list)
        for g in self.groups.values():
            pairs[(g["a"], g["b"])].append(g)
        for lst in pairs.values():
            for i, g in enumerate(sorted(lst, key=lambda x: x["id"])):
                g["lane"] = i - (len(lst) - 1) / 2.0
        att = self.odl.get("attach")
        if self.odl and att in self.nodes:
            self.groups["odl-link"] = {
                "id": "odl-link", "kind": "odl", "a": "ODL", "b": att, "ab": None, "ba": None, "lane": 0,
                "a_if": self.odl.get("router_id"), "b_if": self.odl.get("attach_if")}
        self.lsp_by_key, self.lsp_links, self.on_link = {}, {}, defaultdict(list)
        for lsp in self.lsps:
            self.lsp_by_key[lsp["key"]] = lsp
            links, unresolved = self.resolve_ero(lsp["head"], lsp.get("ero", []))
            self.lsp_links[lsp["key"]] = (links, unresolved)
            if not unresolved:
                for l in links:
                    self.on_link[(l["a_if"], l["b_if"])].append(lsp)

    @staticmethod
    def gid(l):
        return "link:" + "|".join(sorted((l["a_if"], l["b_if"])))

    def node_ids(self):
        ids = sorted(self.nodes)
        return (["ODL"] + ids) if "odl-link" in self.groups else ids

    def name(self, ip):
        if ip == "ODL":
            return "ODL"
        return (self.nodes.get(ip) or {}).get("name") or rname(ip)

    def cost(self, l):
        for key in ("te_metric", "metric"):
            if l.get(key) is not None:
                return l[key]
        return 1

    def avail(self, l, prio=SETUP_PRIORITY):
        v = l["unres"][prio] if l.get("unres") and l["unres"][prio] is not None else l.get("max_resv")
        return float(v or 0.0)

    def reserved(self, l):
        return max(0.0, float(l.get("max_resv") or 0.0) - self.avail(l))

    def util(self, l):
        mr = float(l.get("max_resv") or 0.0)
        return min(1.0, self.reserved(l) / mr) if mr > 0 else 0.0

    def lsp_reserved(self, l):
        return sum((x.get("bw") or 0.0) for x in self.on_link.get((l["a_if"], l["b_if"]), []))

    def subnet(self, a_if, b_if):
        best = None
        try:
            ia, ib = ipaddress.ip_address(a_if), ipaddress.ip_address(b_if)
        except (ValueError, TypeError):
            return None
        for pf in self.prefixes:
            try:
                net = ipaddress.ip_network(pf["prefix"], strict=False)
            except ValueError:
                continue
            if ia in net and ib in net and (best is None or net.prefixlen > best.prefixlen):
                best = net
        return str(best) if best else None

    def resolve_ero(self, head, hops):
        """Map ERO hops (far-end interface addresses, then the tail loopback) onto directed links."""
        cur, links = head, []
        for i, h in enumerate(hops):
            ip = h.get("ip")
            if ip is None:
                return links, ["non-IP hop"]
            if ip == cur and ip in self.nodes:
                continue
            hit = [l for l in self.out.get(cur, []) if l["b_if"] == ip]
            if not hit and ip in self.nodes:
                hit = sorted((l for l in self.out.get(cur, []) if l["b"] == ip), key=self.cost)
            if not hit:
                return links, [ip]
            links.append(hit[0])
            cur = hit[0]["b"]
        return links, []

    def path_cost(self, links):
        return sum(self.cost(l) for l in links)

    def lsp_path_nodes(self, key):
        links, un = self.lsp_links.get(key, ([], []))
        if un or not links:
            return []
        return [links[0]["a"]] + [l["b"] for l in links]


# ------------------------------------------------------------------------- changing LSPs
def build_rpc(spec):
    """Returns (rpc name, request body) for spec['mode'] in add | edit | remove."""
    ref = f'/network-topology:network-topology/topology[topology-id="{TOPOLOGY_ID}"]'
    node = f"pcc://{spec['head']}"
    if spec["mode"] == "remove":
        return "remove-lsp", {"input": {"network-topology-ref": ref, "node": node, "name": spec["name"]}}
    args = {
        "odl-pcep-ietf-stateful:lsp": {"delegate": True, "administrative": bool(spec["admin"])},
        "ero": {"subobject": [{"loose": False, "ip-prefix": {"ip-prefix": f"{ip}/32"}} for ip in spec["ero"]]},
    }
    if spec["mode"] == "add":
        args["endpoints-obj"] = {"ipv4": {"source-ipv4-address": spec["head"],
                                          "destination-ipv4-address": spec["tail"]}}
    if spec.get("send_bw"):
        args["bandwidth"] = {"bandwidth": b64_from_f32(spec["bw"])}
    if SEND_LSPA:
        args["lspa"] = {"setup-priority": 7, "hold-priority": 7, "exclude-any": 0, "include-any": 0,
                        "include-all": 0, "local-protection-desired": False}
    rpc = "add-lsp" if spec["mode"] == "add" else "update-lsp"
    return rpc, {"input": {"network-topology-ref": ref, "node": node, "name": spec["name"], "arguments": args}}


def expected_state(spec):
    """Predicate over a fresh Topology: (matches?, what was seen)."""
    key = f"{spec['head']}|{spec['name']}"
    if spec["mode"] == "add":
        return lambda t: (key in t.lsp_by_key, "the LSP is not listed")
    if spec["mode"] == "remove":
        return lambda t: (key not in t.lsp_by_key, "the LSP is still listed")

    def edited(t):
        l = t.lsp_by_key.get(key)
        if not l:
            return False, "the LSP is not listed"
        def core(ips):  # routers may report the ERO with or without the final destination hop
            ips = [x for x in ips if x]
            return ips[:-1] if ips and ips[-1] == spec.get("tail") else ips
        seen = [h["ip"] for h in l.get("ero", [])]
        if core(seen) != core(list(spec["ero"])):
            return False, "ODL reports the ERO " + (", ".join(str(x) for x in seen) or "(empty)")
        if bool(l.get("admin")) != bool(spec["admin"]):
            return False, "the administrative state differs"
        return True, ""
    return edited


class OpResult:
    def __init__(self, level, text, model, confirmed):
        self.level, self.text, self.model, self.confirmed = level, text, model, confirmed


def run_operation(rest, audit, spec, rib_override=None, cache_path=None):
    """Send one add/update/remove request, then read ODL back to find out what really happened.
    Errors never count as changes: only a successful read-back that shows the change does."""
    rpc, body = build_rpc(spec)
    what = {"add": "create", "edit": "update", "remove": "delete"}[spec["mode"]]
    label = f"{spec['name']} on {spec['head_name']}"
    audit.log("OP", f"{what} requested: {label}", rpc=rpc, spec={k: v for k, v in spec.items() if k != "hops"})
    res = rest.call("POST", f"/rests/operations/network-topology-pcep:{rpc}", body, timeout=RPC_TIMEOUT)
    outcome, detail = rpc_outcome(res)
    audit.log("OP", f"{rpc} outcome={outcome}", detail=detail)

    check = expected_state(spec)
    tries = 1 if outcome == "failed" else VERIFY_TRIES
    verdict, seen, model, last_err = "unverifiable", "", None, None
    for attempt in range(tries):
        if attempt:
            time.sleep(VERIFY_DELAY)
        ok, err, fresh = fetch_model(rest, rib_override)
        if not ok:
            last_err = err
            continue
        commit_cache(fresh, cache_path or (HERE / "odl_te_cache.json"), audit)
        model = fresh
        matched, seen = check(Topology(fresh))
        if matched:
            verdict = "confirmed"
            break
        verdict = "not_seen"
    audit.log("OP", f"read-back after {what}: {verdict}", seen=(seen if verdict != "confirmed" else None) or None,
              error=last_err)

    done = {"add": "Created", "edit": "Updated", "remove": "Deleted"}[spec["mode"]]
    if outcome == "ok":
        if verdict == "confirmed":
            return OpResult("ok", f"{done} LSP {label}. Confirmed by reading ODL back.", model, True)
        if verdict == "not_seen":
            return OpResult("warn", f"ODL accepted the {what} request but the read-back does not show it "
                                    f"({seen}). Nothing is assumed; press Sync now to check again.", model, False)
        return OpResult("warn", f"ODL accepted the {what} request but the read-back failed ({last_err}). "
                                f"The result is unverified; nothing is assumed.", None, False)
    if verdict == "confirmed":
        return OpResult("warn", f"The request returned an error: {detail}. However, the read-back shows the "
                                f"{what} DID take effect for {label}.", model, True)
    if verdict == "not_seen":
        return OpResult("err", f"Could not {what} LSP {label}: {detail}. The read-back does not show the "
                               f"requested change, so no change is assumed.", model, False)
    return OpResult("err", f"Could not {what} LSP {label}: {detail}. The read-back also failed ({last_err}), "
                           f"so the result is unknown; nothing is assumed. Press Sync now to check.", None, False)


# ========================================================================= GUI
INK, MUTED, PAPER, PANEL, RAIL = "#1c2733", "#5b6b7b", "#f3f5f4", "#ffffff", "#cfd6dc"
SEL, SEL_SOFT = "#0b7285", "#a5d8e0"
LSP_C, LSP_SOFT = "#c2255c", "#f5c2d3"
PROV_C, PROV_SOFT = "#5f3dc4", "#d0bfff"
ODL_C, LINK_C = "#1971c2", "#8b98a5"
GOOD, WARN, BAD = "#2b8a3e", "#b76e00", "#c92a2a"
LEVEL_COLOR = {"ok": GOOD, "warn": WARN, "err": BAD, "info": INK, "dim": MUTED}


def util_color(u):
    u = max(0.0, min(1.0, u))
    stops = [(0.0, (43, 138, 62)), (0.5, (230, 160, 0)), (1.0, (201, 42, 42))]
    for (u0, c0), (u1, c1) in zip(stops, stops[1:]):
        if u <= u1:
            f = (u - u0) / (u1 - u0)
            return "#%02x%02x%02x" % tuple(int(c0[i] + (c1[i] - c0[i]) * f) for i in range(3))
    return BAD


class Doc:
    """Writes styled lines into a read-only Text widget."""

    def __init__(self, text):
        self.t = text
        text.configure(state="normal")
        text.delete("1.0", "end")

    def h(self, s):
        self.t.insert("end", s + "\n", "h")

    def sub(self, s):
        self.t.insert("end", "\n" + s + "\n", "sub")

    def kv(self, k, v, tag=None):
        self.t.insert("end", f"{k:<21}", "k")
        self.t.insert("end", f"{v}\n", tag or "")

    def line(self, s, tag=None):
        self.t.insert("end", s + "\n", tag or "")

    def done(self):
        self.t.configure(state="disabled")


class LoginDialog:
    def __init__(self, root, default_url, make_rest, audit):
        self.root, self.make_rest, self.audit = root, make_rest, audit
        self.result = None
        self.q = queue.Queue()
        self.top = tk.Toplevel(root)
        self.top.title("Sign in to OpenDaylight")
        self.top.resizable(False, False)
        self.top.configure(bg=PAPER)
        self.top.protocol("WM_DELETE_WINDOW", self.cancel)
        f = ttk.Frame(self.top, padding=20)
        f.grid()
        head = tkfont.nametofont("TkDefaultFont").copy()
        head.configure(size=13, weight="bold")
        ttk.Label(f, text="Sign in to OpenDaylight", font=head).grid(columnspan=2, sticky="w", pady=(0, 12))
        self.url, self.user, self.pw = tk.StringVar(value=default_url), tk.StringVar(), tk.StringVar()
        for r, (label, var, show) in enumerate((("ODL address", self.url, ""), ("Username", self.user, ""),
                                                ("Password", self.pw, "*")), start=1):
            ttk.Label(f, text=label).grid(row=r, column=0, sticky="w", pady=3, padx=(0, 12))
            e = ttk.Entry(f, textvariable=var, width=34, show=show)
            e.grid(row=r, column=1, pady=3)
            if var is self.user:
                self.user_entry = e
        self.msg = ttk.Label(f, text="", wraplength=360, foreground=BAD)
        self.msg.grid(row=4, columnspan=2, sticky="w", pady=(8, 0))
        bar = ttk.Frame(f)
        bar.grid(row=5, columnspan=2, sticky="e", pady=(12, 0))
        self.offline_btn = ttk.Button(bar, text="Use cached data only", command=self.offline)
        self.go = ttk.Button(bar, text="Sign in", command=self.connect)
        ttk.Button(bar, text="Quit", command=self.cancel).pack(side="right", padx=(8, 0))
        self.go.pack(side="right")
        self.top.bind("<Return>", lambda e: self.connect())
        self.top.update_idletasks()
        self.top.grab_set()
        self.user_entry.focus_set()

    def connect(self):
        url, user, pw = self.url.get().strip(), self.user.get().strip(), self.pw.get()
        if not url or not user:
            self.msg.configure(text="Enter the ODL address and a username.", foreground=BAD)
            return
        self.go.configure(state="disabled")
        self.offline_btn.pack_forget()
        self.msg.configure(text="Connecting...", foreground=MUTED)
        threading.Thread(target=self.probe, args=(url, user, pw), daemon=True).start()
        self.top.after(100, self.poll)

    def probe(self, url, user, pw):
        rest = self.make_rest(url, user, pw)
        res = rest.call("GET", "/rests/data/ietf-restconf-monitoring:restconf-state/capabilities", timeout=10)
        self.q.put((rest, res))

    def poll(self):
        try:
            rest, res = self.q.get_nowait()
        except queue.Empty:
            self.top.after(100, self.poll)
            return
        self.go.configure(state="normal")
        if res.status in (401, 403):
            self.audit.log("LOGIN", "rejected", user=rest.user, status=res.status)
            self.msg.configure(text="ODL rejected that username or password. Check them and try again.",
                               foreground=BAD)
            self.pw.set("")
        elif res.status is None:
            self.audit.log("LOGIN", "ODL unreachable", user=rest.user, error=res.error)
            self.msg.configure(text=f"{res.error}. Check the address and that ODL is running, or open the "
                                    f"cached data and sync later.", foreground=BAD)
            self.pending_rest = rest
            self.offline_btn.pack(side="right", padx=(0, 8))
        else:
            self.audit.log("LOGIN", "ok", user=rest.user, status=res.status)
            self.result = ("online", rest)
            self.top.destroy()

    def offline(self):
        self.audit.log("LOGIN", "continuing with cached data only", user=self.pending_rest.user)
        self.result = ("offline", self.pending_rest)
        self.top.destroy()

    def cancel(self):
        self.result = None
        self.top.destroy()


class App:
    R = 25  # router radius in pixels

    def __init__(self, root, rest, audit, args, cache, offline=False):
        self.root, self.rest, self.audit, self.args = root, rest, audit, args
        self.q = queue.Queue()
        self.net_lock = threading.Lock()
        self.syncing = self.busy = self.synced_session = False
        self.synced_at = None
        self.last_ok = None
        self.odl_state = "unknown"
        self.cache_time = cache.get("synced_at") if cache else None
        self.topo = Topology(cache or empty_model())
        self.layout = load_layout(args.layout)
        self.sel = None
        self.press, self.dragging = None, False
        self.hit_nodes, self.hit_links = [], []
        self.tv_keys, self.head_map = {}, {}
        self._tv_guard = False
        self.pb = self.pb_blank()
        self.next_auto = time.time() + AUTO_SYNC_SECONDS
        rest.on_result = self.rest_cb
        self.build_ui()
        self.ensure_layout()
        self.refresh_all()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(100, self.pump)
        root.after(1000, self.tick)
        self.tick(reschedule=False)
        if offline:
            self.say("warn", "Working from cached data only; ODL was not reachable at sign-in. "
                             "Changes stay disabled until a sync succeeds.")
        elif cache is None:
            self.say("info", "No cached data yet; reading ODL for the first time.")
        else:
            self.say("info", f"Loaded cached data from {stamp(self.cache_time)}; syncing with ODL now.")
        root.after(400, lambda: self.start_sync("startup"))

    # ------------------------------------------------------------------ thread plumbing
    def ui(self, fn, *a, **k):
        self.q.put((fn, a, k))

    def pump(self):
        try:
            while True:
                fn, a, k = self.q.get_nowait()
                try:
                    fn(*a, **k)
                except Exception as e:
                    self.audit.log("ERROR", f"UI callback failed: {e!r}", trace=traceback.format_exc())
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    # ------------------------------------------------------------------ messages
    def log_line(self, level, text):
        w = self.logbox
        w.configure(state="normal")
        w.insert("end", f"{clock()}  {text}\n", level)
        if int(w.index("end-1c").split(".")[0]) > 600:
            w.delete("1.0", "100.0")
        w.see("end")
        w.configure(state="disabled")

    def say(self, level, text, popup=False, title=None):
        self.audit.log("EVENT", text, level=level)
        self.status_var.set(text)
        self.status_lbl.configure(foreground=LEVEL_COLOR.get(level, INK))
        self.log_line(level, text)
        if popup:
            fn = {"err": messagebox.showerror, "warn": messagebox.showwarning}.get(level, messagebox.showinfo)
            fn(title or {"err": "Something went wrong", "warn": "Please check", "ok": "Done"}.get(level, "ODL TE console"),
               text, parent=self.root)

    def rest_cb(self, method, path, res):
        short = path.split("?")[0]
        short = short if len(short) <= 72 else "..." + short[-69:]
        if res.ok:
            self.ui(self.log_line, "dim" if method == "GET" else "ok",
                    f"{method} {short}  ->  HTTP {res.status} ({res.elapsed:.2f}s)")
        else:
            self.ui(self.log_line, "err", f"{method} {short}  failed: {res.error}")

    # ------------------------------------------------------------------ UI construction
    def build_ui(self):
        r = self.root
        r.title("ODL TE console")
        r.geometry("1320x820")
        r.minsize(1060, 660)
        r.configure(bg=PAPER)
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", background=PAPER, foreground=INK)
        style.configure("TNotebook", background=PAPER)
        style.configure("TNotebook.Tab", padding=(14, 6))
        style.configure("Toolbutton", padding=(10, 4))
        style.map("Toolbutton", background=[("selected", SEL_SOFT)])
        base = tkfont.nametofont("TkDefaultFont")
        base.configure(size=10)
        self.f_bold = base.copy()
        self.f_bold.configure(weight="bold")
        self.f_head = base.copy()
        self.f_head.configure(size=12, weight="bold")
        self.f_small = base.copy()
        self.f_small.configure(size=9)
        self.f_mono = tkfont.nametofont("TkFixedFont").copy()
        self.f_mono.configure(size=10)
        self.f_monos = tkfont.nametofont("TkFixedFont").copy()
        self.f_monos.configure(size=9)

        self.status_var, self.timer_var, self.auto_var_text = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.auto_var, self.load_var = tk.BooleanVar(value=True), tk.BooleanVar(value=False)
        self.pb_name_var, self.pb_bw_var = tk.StringVar(), tk.StringVar(value="0")
        self.pb_admin_var = tk.BooleanVar(value=True)

        r.columnconfigure(0, weight=1)
        r.rowconfigure(1, weight=1)
        top = ttk.Frame(r, padding=(12, 8))
        top.grid(row=0, column=0, sticky="ew")
        ttk.Label(top, text="ODL TE console", font=self.f_head).pack(side="left")
        self.dot = tk.Canvas(top, width=12, height=12, highlightthickness=0, bg=PAPER)
        self.dot.pack(side="left", padx=(14, 4))
        ttk.Label(top, text=f"{self.rest.base}  (signed in as {self.rest.user})").pack(side="left")
        self.load_btn = tk.Checkbutton(top, text="Show network load", variable=self.load_var,
                                       command=self.on_load_toggle, indicatoron=False, bg=PAPER, fg=INK,
                                       selectcolor=SEL_SOFT, activebackground=SEL_SOFT, relief="raised",
                                       bd=1, padx=12, pady=4, font=self.f_small)
        self.load_btn.pack(side="right", padx=(10, 0))
        ttk.Label(top, textvariable=self.auto_var_text, foreground=MUTED, width=13).pack(side="right")
        ttk.Checkbutton(top, text="Auto-sync every 60 s", variable=self.auto_var,
                        command=self.on_auto_toggle).pack(side="right", padx=(10, 4))
        self.sync_btn = ttk.Button(top, text="Sync now", command=lambda: self.start_sync("manual"))
        self.sync_btn.pack(side="right", padx=(10, 0))
        self.timer_lbl = ttk.Label(top, textvariable=self.timer_var, font=self.f_bold)
        self.timer_lbl.pack(side="right", padx=(10, 0))

        body = ttk.PanedWindow(r, orient="horizontal")
        body.grid(row=1, column=0, sticky="nsew", padx=12)
        left = ttk.Frame(body)
        right = ttk.Frame(body, width=470)
        body.add(left, weight=3)
        body.add(right, weight=1)
        self.body = body
        r.after(200, lambda: body.sashpos(0, int(r.winfo_width() * 0.60)))
        self.canvas = tk.Canvas(left, bg=PANEL, highlightthickness=1, highlightbackground=RAIL)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<ButtonPress-1>", self.on_press)
        self.canvas.bind("<B1-Motion>", self.on_motion)
        self.canvas.bind("<ButtonRelease-1>", self.on_release)
        self.canvas.bind("<Configure>", lambda e: self.root.after_idle(self.redraw))

        self.nb = ttk.Notebook(right)
        self.nb.pack(fill="both", expand=True, padx=(10, 0))
        self.nb.bind("<<NotebookTabChanged>>", self.on_tab)
        self.build_info_tab()
        self.build_path_tab()

        bot = ttk.Frame(r, padding=(12, 6, 12, 10))
        bot.grid(row=2, column=0, sticky="ew")
        bot.columnconfigure(0, weight=1)
        self.status_lbl = ttk.Label(bot, textvariable=self.status_var, font=self.f_bold, anchor="w")
        self.status_lbl.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        self.logbox = tk.Text(bot, height=7, font=self.f_monos, bg=PANEL, relief="flat", state="disabled",
                              highlightthickness=1, highlightbackground=RAIL, wrap="none")
        self.logbox.grid(row=1, column=0, sticky="ew")
        for lvl, col in LEVEL_COLOR.items():
            self.logbox.tag_configure(lvl, foreground=col)

    def text_widget(self, parent, height=None):
        t = tk.Text(parent, wrap="word", font=self.f_mono, bg=PANEL, relief="flat", padx=8, pady=6,
                    highlightthickness=1, highlightbackground=RAIL, state="disabled", cursor="arrow")
        if height:
            t.configure(height=height)
        t.tag_configure("h", font=self.f_head, spacing3=4)
        t.tag_configure("sub", font=self.f_bold, spacing1=2)
        t.tag_configure("k", foreground=MUTED)
        t.tag_configure("good", foreground=GOOD)
        t.tag_configure("warn", foreground=WARN)
        t.tag_configure("bad", foreground=BAD)
        t.tag_configure("dim", foreground=MUTED)
        return t

    def build_info_tab(self):
        f = ttk.Frame(self.nb, padding=8)
        self.nb.add(f, text="Info")
        ttk.Label(f, text="LSPs", font=self.f_bold).pack(anchor="w")
        box = ttk.Frame(f)
        box.pack(fill="x", pady=(2, 6))
        self.tv = ttk.Treeview(box, columns=("name", "path", "state", "bw"), show="headings",
                               height=5, selectmode="browse")
        for col, text, w in (("name", "LSP", 130), ("path", "Route", 80), ("state", "State", 100), ("bw", "Bandwidth", 90)):
            self.tv.heading(col, text=text)
            self.tv.column(col, width=w, stretch=(col == "name"))
        sb = ttk.Scrollbar(box, orient="vertical", command=self.tv.yview)
        self.tv.configure(yscrollcommand=sb.set)
        self.tv.pack(side="left", fill="x", expand=True)
        sb.pack(side="right", fill="y")
        self.tv.bind("<<TreeviewSelect>>", self.on_tv_select)
        bar = ttk.Frame(f)
        bar.pack(fill="x")
        self.edit_btn = ttk.Button(bar, text="Edit LSP", command=self.edit_selected)
        self.edit_btn.pack(side="left")
        self.del_btn = ttk.Button(bar, text="Delete LSP", command=self.delete_selected)
        self.del_btn.pack(side="left", padx=(8, 0))
        self.lsp_why = ttk.Label(f, text="", foreground=MUTED, wraplength=420, justify="left")
        self.lsp_why.pack(fill="x", pady=(4, 6))
        self.info = self.text_widget(f)
        self.info.pack(fill="both", expand=True)

    def build_path_tab(self):
        f = ttk.Frame(self.nb, padding=8)
        self.nb.add(f, text="Pathing")
        self.pb_title = ttk.Label(f, text="New LSP", font=self.f_head)
        self.pb_title.pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=(6, 2))
        ttk.Label(row, text="Head-end router").pack(side="left")
        self.head_box = ttk.Combobox(row, state="readonly", width=26)
        self.head_box.pack(side="left", padx=(8, 0))
        self.head_box.bind("<<ComboboxSelected>>", self.on_head_pick)
        ttk.Label(f, text="Pick a head-end here or click a router on the map, then click links to extend "
                          "the path hop by hop.", foreground=MUTED, wraplength=420, justify="left").pack(fill="x", pady=(2, 6))
        self.pb_txt = self.text_widget(f, height=13)
        self.pb_txt.pack(fill="both", expand=True)
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=6)
        self.undo_btn = ttk.Button(bar, text="Undo last hop", command=self.pb_undo)
        self.undo_btn.pack(side="left")
        self.clear_btn = ttk.Button(bar, text="Clear path", command=self.pb_clear)
        self.clear_btn.pack(side="left", padx=(8, 0))
        form = ttk.Frame(f)
        form.pack(fill="x")
        ttk.Label(form, text="LSP name").grid(row=0, column=0, sticky="w", pady=2)
        self.name_entry = ttk.Entry(form, textvariable=self.pb_name_var, width=26)
        self.name_entry.grid(row=0, column=1, sticky="w", padx=(8, 0))
        ttk.Label(form, text="Bandwidth (Mbps)").grid(row=1, column=0, sticky="w", pady=2)
        ttk.Entry(form, textvariable=self.pb_bw_var, width=12).grid(row=1, column=1, sticky="w", padx=(8, 0))
        ttk.Checkbutton(form, text="Administratively up", variable=self.pb_admin_var,
                        command=self.pb_refresh).grid(row=2, column=1, sticky="w", padx=(8, 0), pady=2)
        self.pb_name_var.trace_add("write", lambda *a: self.pb_refresh())
        self.pb_bw_var.trace_add("write", lambda *a: self.pb_refresh())
        self.pb_why = ttk.Label(f, text="", foreground=BAD, wraplength=420, justify="left")
        self.pb_why.pack(fill="x", pady=(6, 4))
        bar2 = ttk.Frame(f)
        bar2.pack(fill="x")
        self.apply_btn = ttk.Button(bar2, text="Create LSP", command=self.pb_apply)
        self.apply_btn.pack(side="left")
        self.cancel_edit_btn = ttk.Button(bar2, text="Cancel edit", command=self.pb_cancel_edit)

    # ------------------------------------------------------------------ timer, sync, auto-sync
    def tick(self, reschedule=True):
        now = time.time()
        if self.synced_at is None:
            txt = "CACHE ONLY"
            txt += f"  (cached {stamp(self.cache_time)})" if self.cache_time else "  (no cache yet)"
            col = WARN
        else:
            age = now - self.synced_at
            txt = f"Last sync: {fmt_age(age)} ago"
            col = GOOD if age < 90 else (WARN if age < 300 else BAD)
        if self.last_ok is False:
            txt += "   last attempt failed"
            col = BAD if self.synced_at is not None and now - self.synced_at > 120 else WARN
        self.timer_var.set(txt)
        self.timer_lbl.configure(foreground=col)
        if self.auto_var.get():
            if self.syncing:
                self.auto_var_text.set("syncing...")
            else:
                remain = self.next_auto - now
                self.auto_var_text.set(f"next in {max(0, int(remain))}s")
                if remain <= 0 and not self.busy:
                    self.start_sync("auto")
        else:
            self.auto_var_text.set("auto-sync off")
        if reschedule:
            self.root.after(1000, self.tick)

    def on_auto_toggle(self):
        self.audit.log("ACTION", f"auto-sync {'on' if self.auto_var.get() else 'off'}")
        self.next_auto = time.time() + AUTO_SYNC_SECONDS
        self.say("info", f"Auto-sync {'on (every 60 s)' if self.auto_var.get() else 'off'}.")

    def start_sync(self, reason):
        if self.busy or self.syncing or not self.net_lock.acquire(blocking=False):
            if reason == "manual":
                self.say("info", "A sync or a change is already running; wait for it to finish.")
            return
        self.syncing = True
        self.update_buttons()
        self.audit.log("SYNC", f"start ({reason})")
        threading.Thread(target=self.sync_worker, args=(reason,), daemon=True).start()

    def sync_worker(self, reason):
        ok, err, model, cache_err = False, None, None, None
        try:
            ok, err, model = fetch_model(self.rest, self.args.rib_id)
            if ok:
                cache_err = commit_cache(model, self.args.cache, self.audit)
        except Exception as e:
            ok, err = False, f"unexpected error: {e!r}"
            self.audit.log("ERROR", "sync crashed", trace=traceback.format_exc())
        finally:
            self.net_lock.release()
        self.ui(self.sync_done, reason, ok, err, model, cache_err)

    def sync_done(self, reason, ok, err, model, cache_err):
        self.syncing = False
        self.next_auto = time.time() + AUTO_SYNC_SECONDS
        if ok:
            self.apply_model(model)
            t = self.topo
            n_links = sum(1 for g in t.groups.values() if g["kind"] == "te")
            self.audit.log("SYNC", "ok", reason=reason, routers=len(t.nodes), links=n_links, lsps=len(t.lsps))
            self.say("ok", f"Sync OK ({reason}): {len(t.nodes)} routers, {n_links} links, {len(t.lsps)} LSPs.")
            if cache_err:
                self.say("warn", f"Synced, but the cache file could not be written ({cache_err}).")
        else:
            self.last_ok = False
            self.odl_state = "fail"
            self.audit.log("SYNC", "failed", reason=reason, error=err)
            self.say("err", f"Sync failed: {err}. Still showing the previous data; nothing has been changed.")
            self.redraw()
        self.update_buttons()
        self.tick(reschedule=False)

    def apply_model(self, model):
        """Adopt freshly read ODL data (main thread only)."""
        self.topo = Topology(model)
        self.synced_at = model["synced_at"]
        self.synced_session, self.last_ok, self.odl_state = True, True, "ok"
        self.ensure_layout()
        if self.sel:
            kind, ident = self.sel
            gone = ((kind == "node" and ident not in self.topo.node_ids()) or
                    (kind == "link" and ident not in self.topo.groups) or
                    (kind == "lsp" and ident not in self.topo.lsp_by_key))
            if gone:
                self.say("warn", "The selected item no longer exists in ODL; selection cleared.")
                self.sel = None
        self.pb_revalidate()
        self.refresh_all()

    # ------------------------------------------------------------------ layout / geometry
    def ensure_layout(self):
        ids = self.topo.node_ids()
        if not ids or all(i in self.layout for i in ids):
            return
        edges = [(g["a"], g["b"]) for g in self.topo.groups.values()]
        fixed = {i: self.layout[i] for i in ids if i in self.layout}
        self.layout.update(compute_layout(ids, edges, fixed))
        self.save_layout()

    def save_layout(self):
        try:
            save_json_atomic(self.args.layout, {k: list(v) for k, v in self.layout.items()})
        except OSError as e:
            self.audit.log("ERROR", "could not save layout", error=repr(e))

    def px(self, ident):
        x, y = self.layout.get(ident, (0.5, 0.5))
        w, h = max(self.canvas.winfo_width(), 400), max(self.canvas.winfo_height(), 300)
        return 70 + x * (w - 140), 60 + y * (h - 120)

    def radius(self, ident):
        return 42 if ident == "ODL" else self.R

    def geom(self, g):
        ax, ay = self.px(g["a"])
        bx, by = self.px(g["b"])
        dx, dy = bx - ax, by - ay
        L = math.hypot(dx, dy) or 1.0
        ux, uy = dx / L, dy / L
        nx, ny = -uy, ux
        lane = g.get("lane", 0) * 18
        ax, ay, bx, by = ax + nx * lane, ay + ny * lane, bx + nx * lane, by + ny * lane
        ra, rb = self.radius(g["a"]) + 3, self.radius(g["b"]) + 3
        return dict(ux=ux, uy=uy, nx=nx, ny=ny, L=L,
                    sx=ax + ux * ra, sy=ay + uy * ra, ex=bx - ux * rb, ey=by - uy * rb)

    # ------------------------------------------------------------------ drawing
    def is_pathing(self):
        return self.nb.index(self.nb.select()) == 1

    def label(self, x, y, text, font, fill):
        c = self.canvas
        t = c.create_text(x, y, text=text, font=font, fill=fill)
        bb = c.bbox(t)
        if bb:
            c.tag_lower(c.create_rectangle(bb[0] - 2, bb[1] - 1, bb[2] + 2, bb[3] + 1, fill=PANEL, outline=""), t)

    def band(self, l, color, dash=None):
        g = self.topo.groups.get(Topology.gid(l))
        if not g:
            return
        G = self.geom(g)
        self.canvas.create_line(G["sx"], G["sy"], G["ex"], G["ey"], width=13, fill=color, dash=dash,
                                capstyle="round")

    def arrow_line(self, l, color, load):
        g = self.topo.groups.get(Topology.gid(l))
        if not g:
            return
        G = self.geom(g)
        side = 1 if l["a"] == g["a"] else -1
        off = side * 5 if load else 0
        x1, y1 = G["sx"] + G["nx"] * off, G["sy"] + G["ny"] * off
        x2, y2 = G["ex"] + G["nx"] * off, G["ey"] + G["ny"] * off
        if side == -1:
            x1, y1, x2, y2 = x2, y2, x1, y1
        self.canvas.create_line(x1, y1, x2, y2, width=3, fill=color, arrow="last", arrowshape=(10, 12, 4))

    def redraw(self):
        c = self.canvas
        c.delete("all")
        self.hit_nodes, self.hit_links = [], []
        t = self.topo
        if not t.nodes:
            c.create_text(c.winfo_width() / 2, c.winfo_height() / 2, fill=MUTED, font=self.f_head,
                          text="No topology yet.\nThe map fills in after the first successful sync.")
            self.draw_conn_dot()
            return
        load = self.load_var.get()
        pathing = self.is_pathing()
        lsp_links, lsp_ends = [], set()
        if self.sel and self.sel[0] == "lsp" and self.sel[1] in t.lsp_by_key:
            lsp_links = t.lsp_links[self.sel[1]][0]
            lsp = t.lsp_by_key[self.sel[1]]
            lsp_ends = {lsp["head"], lsp["tail"]}
        prov = self.pb_links() if pathing else []
        for l in lsp_links:
            self.band(l, LSP_SOFT)
        for l in prov:
            self.band(l, PROV_SOFT, dash=(7, 4))
        if self.sel and self.sel[0] == "link" and self.sel[1] in t.groups:
            g = t.groups[self.sel[1]]
            G = self.geom(g)
            c.create_line(G["sx"], G["sy"], G["ex"], G["ey"], width=13, fill=SEL_SOFT, capstyle="round")
        for g in t.groups.values():
            self.draw_group(g, load)
        for l in lsp_links:
            self.arrow_line(l, LSP_C, load)
        for l in prov:
            self.arrow_line(l, PROV_C, load)
        end = self.pb_end() if pathing else None
        for ip in t.node_ids():
            ring = None
            if lsp_ends and ip in lsp_ends:
                ring = (LSP_C, 4)
            if self.sel and self.sel == ("node", ip):
                ring = (SEL, 5)
            if pathing and self.pb["head"] == ip:
                ring = (PROV_C, 5)
            elif pathing and end == ip and prov:
                ring = (PROV_C, 3)
            self.draw_node(ip, ring)
        if load:
            self.draw_legend()
        c.create_text(c.winfo_width() - 12, c.winfo_height() - 12, anchor="se", font=self.f_small, fill=MUTED,
                      text="Drag a router to move it")
        self.draw_conn_dot()

    def draw_group(self, g, load):
        c, t = self.canvas, self.topo
        G = self.geom(g)
        sx, sy, ex, ey, ux, uy, nx, ny = (G[k] for k in ("sx", "sy", "ex", "ey", "ux", "uy", "nx", "ny"))
        D = min(64, max(34, G["L"] * 0.22))  # distance of the interface labels from each node
        if g["kind"] == "odl":
            col = {"ok": GOOD, "fail": BAD}.get(self.odl_state, MUTED)
            c.create_line(sx, sy, ex, ey, width=3, fill=col, dash=(7, 4))
            self.label(ex - ux * D - nx * 12, ey - uy * D - ny * 12, g.get("b_if") or "", self.f_small, MUTED)
            self.label((sx + ex) / 2 + nx * 14, (sy + ey) / 2 + ny * 14, "BGP-LS + PCEP", self.f_small, ODL_C)
        else:
            dirs = [d for d in (g["ab"], g["ba"]) if d]
            if load:
                for dl, side in ((g["ab"], 1), (g["ba"], -1)):
                    if not dl:
                        continue
                    off = side * 5
                    x1, y1, x2, y2 = sx + nx * off, sy + ny * off, ex + nx * off, ey + ny * off
                    if side == -1:
                        x1, y1, x2, y2 = x2, y2, x1, y1
                    u = t.util(dl)
                    c.create_line(x1, y1, x2, y2, width=4, fill=util_color(u), arrow="last", arrowshape=(9, 11, 4))
                    f = 0.36 if side == 1 else 0.64
                    self.label(sx + (ex - sx) * f + nx * side * 17, sy + (ey - sy) * f + ny * side * 17,
                               f"{u * 100:.0f}%", self.f_bold, util_color(u))
            else:
                c.create_line(sx, sy, ex, ey, width=3, fill=LINK_C)
            if g["ab"]:
                self.label(sx + ux * D + nx * 13, sy + uy * D + ny * 13, g["ab"]["a_if"], self.f_small, MUTED)
            if g["ba"]:
                self.label(ex - ux * D - nx * 13, ey - uy * D - ny * 13, g["ba"]["a_if"], self.f_small, MUTED)
            caps = [fmt_bw(d.get("max_resv")) for d in dirs]
            cap = caps[0] if len(set(caps)) <= 1 else " / ".join(caps)
            self.label((sx + ex) / 2, (sy + ey) / 2, cap, self.f_small, INK)
        self.hit_links.append((g["id"], sx, sy, ex, ey))

    def draw_node(self, ip, ring):
        c, t = self.canvas, self.topo
        x, y = self.px(ip)
        if ip == "ODL":
            col = {"ok": GOOD, "fail": BAD}.get(self.odl_state, MUTED)
            if ring:
                c.create_rectangle(x - 48, y - 28, x + 48, y + 28, fill=ring[0], outline="")
            c.create_rectangle(x - 42, y - 22, x + 42, y + 22, fill=PANEL, outline=col, width=3)
            c.create_text(x, y - 5, text="ODL", font=self.f_bold, fill=INK)
            c.create_text(x, y + 10, text=t.odl.get("router_id") or "", font=self.f_small, fill=MUTED)
            self.hit_nodes.append(("ODL", x, y, 42, 22, "rect"))
            return
        r = self.R
        if ring:
            c.create_oval(x - r - ring[1] - 2, y - r - ring[1] - 2, x + r + ring[1] + 2, y + r + ring[1] + 2,
                          fill=ring[0], outline="")
        c.create_oval(x - r, y - r, x + r, y + r, fill=PANEL, outline=INK, width=2)
        c.create_text(x, y, text=t.name(ip), font=self.f_bold, fill=INK)
        c.create_text(x, y + r + 12, text=ip, font=self.f_small, fill=MUTED)
        pcc = (t.nodes.get(ip) or {}).get("pcc")
        if pcc:
            ok = pcc.get("state_sync") == "synchronized"
            c.create_oval(x + r * 0.55, y - r * 0.95, x + r * 0.55 + 10, y - r * 0.95 + 10,
                          fill=GOOD if ok else WARN, outline=PANEL, width=2)
        self.hit_nodes.append((ip, x, y, r, r, "circle"))

    def draw_legend(self):
        c = self.canvas
        h = c.winfo_height()
        x0, y0 = 16, h - 44
        for i in range(60):
            c.create_rectangle(x0 + i * 3, y0, x0 + i * 3 + 3, y0 + 10, fill=util_color(i / 59), outline="")
        c.create_text(x0, y0 - 10, text="Reserved share of reservable bandwidth", anchor="w",
                      font=self.f_small, fill=MUTED)
        c.create_text(x0, y0 + 20, text="0%", anchor="w", font=self.f_small, fill=MUTED)
        c.create_text(x0 + 180, y0 + 20, text="100%", anchor="e", font=self.f_small, fill=MUTED)

    def draw_conn_dot(self):
        d = self.dot
        d.delete("all")
        col = {"ok": GOOD, "fail": BAD}.get(self.odl_state, MUTED)
        d.create_oval(1, 1, 11, 11, fill=col, outline="")

    # ------------------------------------------------------------------ mouse
    def node_at(self, x, y):
        for ident, cx, cy, rx, ry, shape in reversed(self.hit_nodes):
            if shape == "rect":
                if abs(x - cx) <= rx and abs(y - cy) <= ry:
                    return ident
            elif math.hypot(x - cx, y - cy) <= rx + 3:
                return ident
        return None

    def link_at(self, x, y):
        best, best_d = None, 10.0
        for gid, x1, y1, x2, y2 in self.hit_links:
            dx, dy = x2 - x1, y2 - y1
            L2 = dx * dx + dy * dy or 1.0
            u = max(0.0, min(1.0, ((x - x1) * dx + (y - y1) * dy) / L2))
            d = math.hypot(x - (x1 + u * dx), y - (y1 + u * dy))
            if d < best_d:
                best, best_d = gid, d
        return best

    def on_press(self, e):
        self.press = (e.x, e.y, self.node_at(e.x, e.y))
        self.dragging = False

    def on_motion(self, e):
        if not self.press:
            return
        x0, y0, hit = self.press
        if hit and (self.dragging or abs(e.x - x0) > 4 or abs(e.y - y0) > 4):
            self.dragging = True
            w, h = max(self.canvas.winfo_width(), 400), max(self.canvas.winfo_height(), 300)
            self.layout[hit] = (min(1.0, max(0.0, (e.x - 70) / (w - 140))), min(1.0, max(0.0, (e.y - 60) / (h - 120))))
            self.redraw()

    def on_release(self, e):
        press, dragged = self.press, self.dragging
        self.press, self.dragging = None, False
        if not press:
            return
        if dragged:
            self.save_layout()
            return
        node = self.node_at(e.x, e.y)
        link = None if node else self.link_at(e.x, e.y)
        if self.is_pathing():
            if node:
                self.pb_node_clicked(node)
            elif link:
                self.pb_click_link(link)
            return
        if node:
            self.select("node", node)
        elif link:
            self.select("link", link)
        else:
            self.select(None, None)

    # ------------------------------------------------------------------ selection and info pane
    def on_tab(self, _e=None):
        mode = "pathing" if self.is_pathing() else "info"
        self.audit.log("ACTION", f"switched to the {mode} pane")
        self.redraw()

    def on_load_toggle(self):
        self.audit.log("ACTION", f"network load view {'on' if self.load_var.get() else 'off'}")
        self.redraw()

    def select(self, kind, ident):
        self.sel = (kind, ident) if kind else None
        self.audit.log("SELECT", f"{kind or 'nothing'}: {ident or ''}")
        if kind != "lsp":
            self._tv_guard = True
            self.tv.selection_remove(*self.tv.selection())
            self._tv_guard = False
        self.redraw()
        self.render_info()
        self.update_buttons()

    def on_tv_select(self, _e=None):
        if self._tv_guard:
            return
        sel = self.tv.selection()
        if sel:
            self.select("lsp", self.tv_keys[sel[0]])

    def refresh_all(self):
        self.refresh_lsp_list()
        self.refresh_head_choices()
        self.render_info()
        self.update_buttons()
        self.pb_refresh()
        self.redraw()

    def refresh_lsp_list(self):
        self._tv_guard = True
        self.tv.delete(*self.tv.get_children())
        self.tv_keys = {}
        t = self.topo
        for i, l in enumerate(sorted(t.lsps, key=lambda x: (x["head"], str(x["name"])))):
            iid = str(i)
            self.tv_keys[iid] = l["key"]
            state = ("up" if l["admin"] else "admin down") + "/" + str(l["operational"] or "?")
            self.tv.insert("", "end", iid=iid, values=(
                l["name"], f"{t.name(l['head'])} to {t.name(l['tail'])}", state, fmt_bw(l["bw"])))
            if self.sel == ("lsp", l["key"]):
                self.tv.selection_set(iid)
        self._tv_guard = False

    def render_info(self):
        d = Doc(self.info)
        t = self.topo
        if not self.sel:
            d.h("Nothing selected")
            d.line("Click a router or a link on the map, or pick an LSP from the list above.", "dim")
            if self.synced_at is None:
                d.line("\nShowing cached data. Details can be out of date until the first sync succeeds.", "warn")
        else:
            kind, ident = self.sel
            if kind == "node":
                self.info_odl(d) if ident == "ODL" else self.info_node(d, ident)
            elif kind == "link":
                g = t.groups.get(ident)
                if g and g["kind"] == "odl":
                    self.info_odl(d)
                elif g:
                    self.info_link(d, g)
            elif kind == "lsp" and ident in t.lsp_by_key:
                self.info_lsp(d, ident)
        d.done()

    def traffic_note(self, d):
        d.sub("Traffic")
        d.line("Offered traffic is not available: ODL has no interface counters. Reserved bandwidth from the "
               "TE database and from the reported LSPs is shown instead.", "dim")

    def info_odl(self, d):
        o, t = self.topo.odl, self.topo
        d.h("OpenDaylight controller")
        d.kv("Address", o.get("url", self.rest.base))
        d.kv("BGP router ID", o.get("router_id") or "n/a")
        d.kv("BGP AS", o.get("as") or "n/a")
        d.kv("RIB", o.get("rib_id") or "n/a")
        state = {"ok": ("reachable, last sync succeeded", "good"), "fail": ("last sync FAILED", "bad")}.get(
            self.odl_state, ("not checked yet", "warn"))
        d.kv("Connection", state[0], state[1])
        d.kv("Last sync", stamp(self.synced_at) if self.synced_at else "none this session", None)
        d.kv("Peers with", f"{t.name(o.get('attach'))} via {o.get('attach_if')}" if o.get("attach") else "unknown")
        d.sub("BGP neighbours")
        for n in o.get("neighbors", []) or []:
            d.kv(str(n.get("address")), f"{n.get('session')}", "good" if n.get("session") == "ESTABLISHED" else "warn")
            fams = ", ".join(f"{f['name']}{'' if f.get('active') else ' (inactive)'}" for f in n.get("families", []))
            if fams:
                d.line(f"    families: {fams}", "dim")
            if n.get("uptime") is not None:
                d.line(f"    uptime counter {n['uptime']} (as reported by ODL)", "dim")
        if not o.get("neighbors"):
            d.line("none reported", "dim")
        d.sub("PCEP sessions")
        pcc = [n for n in t.nodes.values() if n.get("pcc")]
        for n in sorted(pcc, key=lambda x: x["ip"]):
            p = n["pcc"]
            d.kv(n["name"], f"{p.get('state_sync')}", "good" if p.get("state_sync") == "synchronized" else "warn")
        if not pcc:
            d.line("none reported", "dim")

    def info_node(self, d, ip):
        t = self.topo
        n = t.nodes.get(ip)
        if not n:
            return
        d.h(f"{n['name']}   router")
        d.kv("Router ID", ip)
        p = n.get("pcc")
        if p:
            d.kv("PCEP session", str(p.get("state_sync") or "unknown"), "good" if p.get("state_sync") == "synchronized" else "warn")
            d.kv("LSP update", "supported" if p.get("update") else "not supported", None if p.get("update") else "warn")
            d.kv("PCE-initiated LSPs", "supported" if p.get("initiation") else "not supported",
                 None if p.get("initiation") else "warn")
        else:
            d.kv("PCEP session", "none reported by ODL", "warn")
        if ip == t.odl.get("attach"):
            d.kv("ODL peering", f"BGP-LS and PCEP via {t.odl.get('attach_if')}")
        d.sub("Interfaces")
        for l in sorted(t.out.get(ip, []), key=lambda x: x["a_if"]):
            u = t.util(l)
            d.line(f"{l['a_if']} to {t.name(l['b'])} ({l['b_if']})")
            d.line(f"    metric {t.cost(l)}   reservable {fmt_bw(l.get('max_resv'))}", "dim")
            d.line(f"    reserved {fmt_bw(t.reserved(l))} ({u * 100:.1f}%)",
                   "bad" if u >= 0.9 else "warn" if u >= 0.6 else "good")
        if not t.out.get(ip):
            d.line("no links known from BGP-LS", "dim")
        if n.get("prefixes"):
            d.sub("Advertised prefixes")
            for pf in sorted(n["prefixes"], key=lambda x: x["prefix"]):
                d.line(f"{pf['prefix']}   metric {pf['metric']}")
        d.sub("LSPs")
        head, tail, transit = [], [], []
        for l in t.lsps:
            if l["head"] == ip:
                head.append(l["name"])
            elif l["tail"] == ip:
                tail.append(l["name"])
            elif ip in t.lsp_path_nodes(l["key"]):
                transit.append(l["name"])
        d.kv("Head-end of", ", ".join(head) or "none")
        d.kv("Tail-end of", ", ".join(tail) or "none")
        d.kv("Transit for", ", ".join(transit) or "none")
        out_res = sum(t.reserved(l) for l in t.out.get(ip, []))
        d.sub("Traffic")
        d.kv("Reserved outbound", fmt_bw(out_res))
        d.line("Offered traffic is not available: ODL has no interface counters.", "dim")

    def info_link(self, d, g):
        t = self.topo
        d.h(f"{t.name(g['a'])} to {t.name(g['b'])}   link")
        ref = g["ab"] or g["ba"]
        d.kv("Subnet", t.subnet(ref["a_if"], ref["b_if"]) or "n/a")
        for dl in (g["ab"], g["ba"]):
            if dl is None:
                d.sub("Other direction")
                d.line("not advertised in BGP-LS", "warn")
                continue
            u = t.util(dl)
            d.sub(f"{t.name(dl['a'])} to {t.name(dl['b'])}")
            d.kv("Interfaces", f"{dl['a_if']} to {dl['b_if']}")
            d.kv("Metric", f"IGP {dl.get('metric')}, TE {dl.get('te_metric')}")
            d.kv("Link capacity", fmt_bw(dl.get("max_bw")))
            d.kv("Reservable", fmt_bw(dl.get("max_resv")))
            d.kv("Reserved", f"{fmt_bw(t.reserved(dl))} ({u * 100:.1f}%)",
                 "bad" if u >= 0.9 else "warn" if u >= 0.6 else "good")
            d.kv("Unreserved", f"{fmt_bw(t.avail(dl))} at setup priority {SETUP_PRIORITY}")
            lsps = t.on_link.get((dl["a_if"], dl["b_if"]), [])
            d.kv("Carried LSPs", ", ".join(x["name"] for x in lsps) or "none")
            d.kv("LSP bandwidth", fmt_bw(t.lsp_reserved(dl)))
        self.traffic_note(d)

    def info_lsp(self, d, key):
        t = self.topo
        l = t.lsp_by_key[key]
        links, un = t.lsp_links[key]
        d.h(str(l["name"]))
        d.kv("Route", f"{t.name(l['head'])} to {t.name(l['tail'])}   ({l['head']} to {l['tail']})")
        up = l["admin"] and l["operational"] == "up"
        d.kv("State", f"admin {'up' if l['admin'] else 'down'}, operational {l['operational'] or 'unknown'}",
             "good" if up else "warn")
        d.kv("Delegated to ODL", "yes" if l["delegate"] else "no")
        d.kv("Created by", "ODL (PCE-initiated)" if l["create"] else "the router (PCC-initiated)")
        d.kv("Identifiers", f"PLSP-ID {l['plsp_id']}, tunnel {l['tunnel_id']}, LSP-ID {l['lsp_id']}")
        if l.get("label"):
            d.kv("Binding label", str(l["label"]))
        if l.get("setup") is not None:
            d.kv("Priorities", f"setup {l['setup']}, hold {l['hold']}")
        d.sub("Path cost")
        if un or not links:
            d.line(f"cannot map hop {un[0] if un else '(none)'} onto the BGP-LS topology", "warn")
        else:
            d.kv("TE metric total", f"{t.path_cost(links)} over {len(links)} hops")
        d.sub("Bandwidth")
        d.kv("Reserved", fmt_bw(l["bw"]) if l["bw"] is not None else "not reported")
        if links and not un:
            tight = min(links, key=t.avail)
            d.kv("Headroom", f"{fmt_bw(t.avail(tight))} (tightest: {t.name(tight['a'])} to {t.name(tight['b'])})")
            d.kv("Ceiling on this path", fmt_bw((l["bw"] or 0.0) + t.avail(tight)))
        d.sub("ERO")
        for i, h in enumerate(l["ero"], 1):
            via = ""
            if h["ip"]:
                hit = next((x for x in links if x["b_if"] == h["ip"]), None)
                if hit:
                    via = f"  to {t.name(hit['b'])}"
                elif h["ip"] in t.nodes:
                    via = f"  {t.name(h['ip'])} (destination)"
            d.line(f"{i}. {h['ip'] or 'non-IP hop'}/32  {'loose' if h['loose'] else 'strict'}{via}")
        if not l["ero"]:
            d.line("no ERO reported", "dim")

    # ------------------------------------------------------------------ buttons
    def update_buttons(self):
        busy = self.busy or self.syncing
        self.sync_btn.configure(state="disabled" if busy else "normal")
        lsp = self.topo.lsp_by_key.get(self.sel[1]) if self.sel and self.sel[0] == "lsp" else None
        why = ""
        can_edit = can_del = False
        if not lsp:
            why = "Select an LSP to edit or delete it."
        elif not self.synced_session:
            why = "Changes are disabled until ODL has been read successfully once this session."
        elif self.busy:
            why = "A change is in progress."
        else:
            pcc = (self.topo.nodes.get(lsp["head"]) or {}).get("pcc") or {}
            if not lsp["delegate"]:
                why = "Not delegated to ODL, so the router controls this LSP. Edit it on the router."
            elif not pcc.get("update"):
                why = "The head-end did not advertise LSP update support."
            else:
                can_edit = True
            if not lsp["create"]:
                why += (" " if why else "") + "Not created by ODL, so ODL cannot delete it. Remove it on the router."
            else:
                can_del = True
        self.edit_btn.configure(state="normal" if can_edit else "disabled")
        self.del_btn.configure(state="normal" if can_del else "disabled")
        self.lsp_why.configure(text=why)
        self.pb_refresh()

    # ------------------------------------------------------------------ pathing pane
    @staticmethod
    def pb_blank():
        return dict(head=None, hops=[], edit=None, tail=None, orig=[], orig_bw=0.0, orig_admin=True)

    def pb_links(self):
        return [self.topo.dl[k] for k in self.pb["hops"] if k in self.topo.dl]

    def pb_end(self):
        links = self.pb_links()
        return links[-1]["b"] if links else self.pb["head"]

    def refresh_head_choices(self):
        self.head_map = {}
        for ip, n in sorted(self.topo.nodes.items()):
            if n.get("pcc"):
                lab = f"{n['name']}  {ip}" + ("" if n["pcc"].get("initiation") else "  (no PCE initiation)")
                self.head_map[lab] = ip
        self.head_box.configure(values=list(self.head_map))

    def on_head_pick(self, _e=None):
        ip = self.head_map.get(self.head_box.get())
        if ip:
            self.pb_set_head(ip)

    def pb_set_head(self, ip):
        if self.pb["edit"]:
            self.say("info", "The head-end of an LSP being edited cannot change.")
            return
        n = self.topo.nodes.get(ip)
        if not n:
            return
        p = n.get("pcc")
        if not p:
            self.say("warn", f"{n['name']} has no PCEP session with ODL, so it cannot be a head-end.")
            return
        if not p.get("initiation"):
            self.say("warn", f"{n['name']} did not advertise PCE-initiated LSP support, so it cannot be a head-end.")
            return
        self.pb.update(head=ip, hops=[])
        self.audit.log("PATH", f"head-end set to {n['name']}", head=ip)
        self.pb_refresh()
        self.redraw()

    def pb_node_clicked(self, node):
        if node == "ODL":
            self.say("info", "ODL is the controller and cannot be part of an LSP path.")
        elif not self.pb["head"]:
            self.pb_set_head(node)
        else:
            self.say("info", f"Click a link attached to {self.topo.name(self.pb_end())} to extend the path.")

    def pb_click_link(self, gid):
        t, pb = self.topo, self.pb
        g = t.groups.get(gid)
        if not g or g["kind"] == "odl":
            self.say("info", "That is the ODL connection, not a router link.")
            return
        if not pb["head"]:
            self.say("info", "Choose a head-end router first.")
            return
        cur = self.pb_end()
        dl = g["ab"] if g["a"] == cur else (g["ba"] if g["b"] == cur else None)
        if dl is None:
            self.say("warn", f"That link is not attached to {t.name(cur)}, the current end of the path.")
            return
        visited = {pb["head"]} | {l["b"] for l in self.pb_links()}
        if dl["b"] in visited:
            self.say("warn", f"{t.name(dl['b'])} is already on the path; a loop is not allowed.")
            return
        pb["hops"].append((dl["a_if"], dl["b_if"]))
        self.audit.log("PATH", f"hop added: {t.name(dl['a'])} to {t.name(dl['b'])}", link=list(pb["hops"][-1]))
        self.pb_refresh()
        self.redraw()

    def pb_undo(self):
        if self.pb["hops"]:
            k = self.pb["hops"].pop()
            self.audit.log("PATH", "last hop removed", link=list(k))
            self.pb_refresh()
            self.redraw()

    def pb_clear(self):
        if self.pb["edit"]:
            self.pb["hops"] = list(self.pb["orig"])
            self.audit.log("PATH", "path reset to the LSP's current route")
        else:
            self.pb.update(head=None, hops=[])
            self.head_box.set("")
            self.audit.log("PATH", "path cleared")
        self.pb_refresh()
        self.redraw()

    def pb_cancel_edit(self):
        name = self.pb["edit"]
        self.pb = self.pb_blank()
        self.head_box.set("")
        self.pb_name_var.set("")
        self.pb_bw_var.set("0")
        self.pb_admin_var.set(True)
        self.audit.log("PATH", f"edit cancelled: {name}")
        self.pb_refresh()
        self.redraw()

    def pb_revalidate(self):
        pb, t = self.pb, self.topo
        if pb["edit"] and pb["edit"] not in t.lsp_by_key:
            self.say("warn", "The LSP being edited no longer exists in ODL; edit cancelled.")
            self.pb_cancel_edit()
            return
        if pb["head"] and pb["head"] not in t.nodes:
            pb.update(head=None, hops=[])
            self.say("warn", "The path's head-end is gone from the topology; the path was cleared.")
        elif any(k not in t.dl for k in pb["hops"]):
            pb["hops"] = list(pb["orig"]) if pb["edit"] and all(k in t.dl for k in pb["orig"]) else []
            self.say("warn", "A link on the planned path changed in ODL; the planned path was reset.")

    def pb_bw(self):
        s = self.pb_bw_var.get().strip()
        if not s:
            return 0.0
        try:
            v = float(s)
        except ValueError:
            return None
        return mbps_to_bytes(v) if v >= 0 and math.isfinite(v) else None

    def pb_credit(self, key):
        """When editing, the LSP's own reservation does not count against it on links it already uses."""
        pb = self.pb
        return pb["orig_bw"] if pb["edit"] and key in pb["orig"] else 0.0

    def pb_problems(self):
        t, pb = self.topo, self.pb
        links, P = self.pb_links(), []
        if not self.synced_session:
            P.append("Changes are disabled until ODL has been read successfully once this session.")
        if self.busy:
            P.append("A change is in progress.")
        if not pb["head"]:
            P.append("Choose a head-end router.")
        elif not links:
            P.append("Add at least one link to the path.")
        name = self.pb_name_var.get().strip()
        if not name:
            P.append("Enter an LSP name.")
        elif not NAME_RE.match(name):
            P.append("The LSP name can use letters, digits, '_', '-' and '.', up to 48 characters.")
        elif not pb["edit"] and pb["head"] and f"{pb['head']}|{name}" in t.lsp_by_key:
            P.append(f"{t.name(pb['head'])} already has an LSP called {name}.")
        if self.pb_bw() is None:
            P.append("Bandwidth must be a number of Mbps, 0 or more.")
        if pb["edit"] and links and self.pb_end() != pb["tail"]:
            P.append(f"An update cannot change the destination; the path must end at {t.name(pb['tail'])}.")
        if pb["edit"] and links and not P:
            bw = self.pb_bw() or 0.0
            if (pb["hops"] == pb["orig"] and abs(bw - pb["orig_bw"]) < 1.0
                    and bool(self.pb_admin_var.get()) == pb["orig_admin"]):
                P.append("Nothing has changed yet.")
        return P

    def pb_refresh(self):
        t, pb = self.topo, self.pb
        edit = pb["edit"]
        self.pb_title.configure(text=f"Editing LSP {pb['edit'].split('|', 1)[1]}" if edit else "New LSP")
        if edit:
            self.name_entry.configure(state="disabled")
            self.head_box.configure(state="disabled")
            self.cancel_edit_btn.pack(side="left", padx=(8, 0))
            self.clear_btn.configure(text="Reset path")
            self.apply_btn.configure(text="Apply update")
        else:
            self.name_entry.configure(state="normal")
            self.head_box.configure(state="readonly")
            self.cancel_edit_btn.pack_forget()
            self.clear_btn.configure(text="Clear path")
            self.apply_btn.configure(text="Create LSP")
        if pb["head"]:
            n = t.nodes.get(pb["head"], {})
            self.head_box.set(next((k for k, v in self.head_map.items() if v == pb["head"]),
                                   f"{n.get('name', '')}  {pb['head']}"))
        links = self.pb_links()
        d = Doc(self.pb_txt)
        if not pb["head"]:
            d.line("No head-end chosen yet.", "dim")
        else:
            d.kv("Head-end", f"{t.name(pb['head'])}  {pb['head']}")
            if not links:
                d.line(f"\nNo hops yet. Click a link attached to {t.name(pb['head'])} on the map.", "dim")
            for i, l in enumerate(links, 1):
                a = t.avail(l) + self.pb_credit((l["a_if"], l["b_if"]))
                d.line(f"{i}. {t.name(l['a'])} to {t.name(l['b'])}   {l['a_if']} to {l['b_if']}")
                d.line(f"     metric {t.cost(l)}   available {fmt_bw(a)}", "dim")
            if links:
                end = self.pb_end()
                avail = [(t.avail(l) + self.pb_credit((l["a_if"], l["b_if"])), l) for l in links]
                low, tight = min(avail, key=lambda x: x[0])
                d.sub("Summary")
                d.kv("Destination", f"{t.name(end)}  {end}")
                d.kv("Path cost", f"{t.path_cost(links)} (TE metric), {len(links)} hops")
                d.kv("Available", f"{fmt_bw(low)} at setup priority {SETUP_PRIORITY}")
                d.line(f"                     tightest: {t.name(tight['a'])} to {t.name(tight['b'])}", "dim")
                bw = self.pb_bw()
                if bw is not None:
                    if bw > low + 0.5:
                        d.kv("Requested", f"{fmt_bw(bw)}   exceeds available by {fmt_bw(bw - low)}", "bad")
                    else:
                        d.kv("Requested", f"{fmt_bw(bw)}   fits", "good")
                d.kv("ERO to send", ", ".join([l["b_if"] for l in links] + [end]))
        d.done()
        problems = self.pb_problems()
        self.pb_why.configure(text=problems[0] if problems else "")
        self.apply_btn.configure(state="disabled" if problems else "normal")
        self.undo_btn.configure(state="normal" if pb["hops"] and not self.busy else "disabled")
        self.clear_btn.configure(state="normal" if (pb["head"] or pb["hops"]) and not self.busy else "disabled")

    # ------------------------------------------------------------------ create / edit / delete
    def edit_selected(self):
        key = self.sel[1] if self.sel and self.sel[0] == "lsp" else None
        l = self.topo.lsp_by_key.get(key)
        if not l:
            return
        links, un = self.topo.lsp_links[key]
        hops = [(x["a_if"], x["b_if"]) for x in links] if not un else []
        self.pb = dict(head=l["head"], hops=list(hops), edit=key, tail=l["tail"], orig=list(hops),
                       orig_bw=float(l["bw"] or 0.0), orig_admin=bool(l["admin"]))
        self.pb_name_var.set(str(l["name"]))
        self.pb_bw_var.set(f"{bytes_to_mbps(l['bw'] or 0.0):.6g}")
        self.pb_admin_var.set(bool(l["admin"]))
        self.audit.log("PATH", f"editing {l['name']} on {self.topo.name(l['head'])}", key=key)
        self.nb.select(1)
        if un:
            self.say("warn", f"Could not map hop {un[0]} onto the topology, so the current route could not be "
                             f"loaded. Build the new path link by link.")
        else:
            self.say("info", f"Editing {l['name']}: change the hops, bandwidth or state, then apply the update.")
        self.pb_refresh()
        self.redraw()

    def spec_from_builder(self):
        t, pb = self.topo, self.pb
        links, end = self.pb_links(), self.pb_end()
        bw = self.pb_bw() or 0.0
        return dict(
            mode="edit" if pb["edit"] else "add", head=pb["head"], head_name=t.name(pb["head"]),
            name=self.pb_name_var.get().strip(), tail=end, tail_name=t.name(end),
            ero=[l["b_if"] for l in links] + [end], hops=list(pb["hops"]), bw=bw,
            send_bw=bw > 0 or (bool(pb["edit"]) and pb["orig_bw"] > 0), admin=bool(self.pb_admin_var.get()),
            cost=t.path_cost(links))

    def pb_apply(self):
        problems = self.pb_problems()
        if problems:
            self.say("warn", problems[0])
            return
        spec = self.spec_from_builder()
        links = self.pb_links()
        low = min(self.topo.avail(l) + self.pb_credit((l["a_if"], l["b_if"])) for l in links)
        verb = "Update" if spec["mode"] == "edit" else "Create"
        text = (f"{verb} LSP {spec['name']}?\n\nHead-end: {spec['head_name']} ({spec['head']})\n"
                f"Destination: {spec['tail_name']} ({spec['tail']})\nPath cost: {spec['cost']}\n"
                f"ERO: {', '.join(spec['ero'])}\nBandwidth: {fmt_bw(spec['bw'])}\n"
                f"Administratively {'up' if spec['admin'] else 'down'}")
        if spec["bw"] > low + 0.5:
            text += (f"\n\nThe requested bandwidth is more than the {fmt_bw(low)} the path can offer, so the "
                     f"router will probably reject it. Send it anyway?")
        if not messagebox.askyesno(f"{verb} LSP", text, parent=self.root, default="no"):
            self.audit.log("ACTION", f"{verb.lower()} cancelled by the operator", name=spec["name"])
            return
        self.start_op(spec)

    def delete_selected(self):
        key = self.sel[1] if self.sel and self.sel[0] == "lsp" else None
        l = self.topo.lsp_by_key.get(key)
        if not l:
            return
        name, head = l["name"], self.topo.name(l["head"])
        if not messagebox.askyesno("Delete LSP", f"Delete LSP {name} on {head}?\n\nODL will send remove-lsp and "
                                   f"the tunnel will be torn down.", parent=self.root, default="no"):
            self.audit.log("ACTION", "delete cancelled by the operator", name=name)
            return
        self.start_op(dict(mode="remove", head=l["head"], head_name=head, name=name))

    def start_op(self, spec):
        if self.syncing:
            self.say("info", "A sync is running; the change will start when it finishes.")
        self.busy = True
        self.update_buttons()
        what = {"add": "create", "edit": "update", "remove": "delete"}[spec["mode"]]
        self.say("info", f"Sending {what} request for {spec['name']} on {spec['head_name']}; waiting for the router "
                         f"(up to {RPC_TIMEOUT} s)...")
        threading.Thread(target=self.op_worker, args=(spec,), daemon=True).start()

    def op_worker(self, spec):
        if not self.net_lock.acquire(timeout=40):
            self.ui(self.op_done, spec, OpResult("err", "ODL is busy with a sync; nothing was sent. Try again.",
                                                 None, False))
            return
        try:
            res = run_operation(self.rest, self.audit, spec, self.args.rib_id, self.args.cache)
        except Exception as e:
            self.audit.log("ERROR", "operation crashed", trace=traceback.format_exc())
            res = OpResult("err", f"Unexpected error: {e!r}. The result is unknown; press Sync now to check.",
                           None, False)
        finally:
            self.net_lock.release()
        self.ui(self.op_done, spec, res)

    def op_done(self, spec, res):
        self.busy = False
        if res.model:
            self.apply_model(res.model)
        elif res.level != "ok":
            self.last_ok = False if self.odl_state != "ok" else self.last_ok
        self.next_auto = time.time() + AUTO_SYNC_SECONDS
        self.say(res.level, res.text, popup=res.level in ("err", "warn"))
        if res.confirmed:
            if spec["mode"] in ("add", "edit"):
                self.pb = self.pb_blank()
                self.head_box.set("")
                self.pb_name_var.set("")
                self.pb_bw_var.set("0")
                self.pb_admin_var.set(True)
                self.select("lsp", f"{spec['head']}|{spec['name']}")
                self.nb.select(0)
            else:
                self.select(None, None)
        self.update_buttons()
        self.redraw()
        self.tick(reschedule=False)

    def on_close(self):
        if self.busy and not messagebox.askyesno(
                "Change in progress", "A change is still being sent to ODL. Quit anyway? You can check the "
                "result later with a sync.", parent=self.root, default="no"):
            return
        self.audit.log("EXIT", "console closed")
        self.root.destroy()


# ========================================================================= entry point
def main():
    ap = argparse.ArgumentParser(description="Interactive RESTCONF console for OpenDaylight BGP-LS and PCEP.")
    ap.add_argument("--url", default=DEFAULT_URL, help=f"ODL RESTCONF base URL (default {DEFAULT_URL})")
    ap.add_argument("--rib-id", default=None, help="BGP RIB / protocol name if ODL has more than one")
    ap.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    ap.add_argument("--cache", default=str(HERE / "odl_te_cache.json"))
    ap.add_argument("--audit", default=str(HERE / "odl_te_audit.log"))
    ap.add_argument("--layout", default=str(HERE / "odl_te_layout.json"))
    args = ap.parse_args()
    if tk is None:
        sys.exit("tkinter is not installed. On Debian/Ubuntu: sudo apt install python3-tk")
    audit = Audit(args.audit)
    audit.log("START", "console starting", url=args.url, cache=args.cache, pid=os.getpid(),
              os_user=getpass.getuser())
    root = tk.Tk()
    root.withdraw()
    dlg = LoginDialog(root, args.url, lambda u, n, p: Rest(u, n, p, audit, verify=not args.insecure), audit)
    root.wait_window(dlg.top)
    if not dlg.result:
        audit.log("EXIT", "sign-in cancelled")
        root.destroy()
        return
    mode, rest = dlg.result
    root.deiconify()
    App(root, rest, audit, args, load_cache(args.cache, audit), offline=(mode == "offline"))
    root.mainloop()


if __name__ == "__main__":
    main()
