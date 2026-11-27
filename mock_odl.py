import base64, json, struct, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def b64(v): return base64.b64encode(struct.pack(">f", float(v))).decode()
def rid(ip): a = [int(x) for x in ip.split(".")]; return (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]
def desc(ip): return {"as-number": 64570, "area-id": 0, "domain-id": 0, "ospf-node": {"ospf-router-id": rid(ip)}}

G = 125e6
# (a, b, a_if, b_if, max_resv, unreserved@7)
LINKS = [
    ("10.15.69.1", "10.15.69.2", "10.1.2.1", "10.1.2.2", G, G),
    ("10.15.69.2", "10.15.69.1", "10.1.2.2", "10.1.2.1", G, 12.5e6),
    ("10.15.69.2", "10.15.69.3", "10.2.3.1", "10.2.3.2", G, G),
    ("10.15.69.3", "10.15.69.2", "10.2.3.2", "10.2.3.1", G, 12.5e6),
    ("10.15.69.1", "10.15.69.3", "10.3.1.2", "10.3.1.1", 125000.0, 125000.0),
    ("10.15.69.3", "10.15.69.1", "10.3.1.1", "10.3.1.2", 125000.0, 125000.0),
]
PREFIXES = [("10.15.69.1", "192.168.52.0/24"), ("10.15.69.1", "10.1.2.0/30"), ("10.15.69.1", "10.3.1.0/30"),
            ("10.15.69.1", "10.15.69.1/32"), ("10.15.69.2", "10.1.2.0/30"), ("10.15.69.2", "10.2.3.0/30"),
            ("10.15.69.2", "10.15.69.2/32"), ("10.15.69.3", "10.2.3.0/30"), ("10.15.69.3", "10.3.1.0/30"),
            ("10.15.69.3", "10.15.69.3/32")]

STATE = {"lsps": {}, "fail_reads": 0}
LOCK = threading.Lock()


def seed():
    STATE["lsps"] = {("10.15.69.3", "R3_t9651"): dict(
        head="10.15.69.3", name="R3_t9651", tail="10.15.69.1", ero=["10.2.3.1", "10.1.2.1", "10.15.69.1"],
        bw=112.5e6, delegate=False, admin=True, create=False, plsp=9652, tunnel=9651, lspid=2)}


def lsp_json(l):
    return {"name": l["name"], "path": [{
        "lsp-id": l["lspid"],
        "odl-pcep-ietf-stateful:lsp": {
            "delegate": l["delegate"],
            "tlvs": {"symbolic-path-name": {"path-name": base64.b64encode(l["name"].encode()).decode()},
                     "lsp-identifiers": {"tunnel-id": l["tunnel"], "lsp-id": l["lspid"], "ipv4": {
                         "ipv4-tunnel-sender-address": l["head"], "ipv4-extended-tunnel-id": l["tail"],
                         "ipv4-tunnel-endpoint-address": l["tail"]}},
                     "path-binding": {"mpls-label": 24004}},
            "plsp-id": l["plsp"], "administrative": l["admin"], "odl-pcep-ietf-initiated:create": l["create"],
            "remove": False, "ignore": False, "operational": "up", "sync": False},
        "lspa": {"setup-priority": 7, "hold-priority": 7},
        "ero": {"subobject": [{"loose": False, "ip-prefix": {"ip-prefix": ip + "/32"}} for ip in l["ero"]]},
        "bandwidth": {"bandwidth": b64(l["bw"])}}]}


def pcep():
    nodes = []
    for ip in ("10.15.69.1", "10.15.69.2", "10.15.69.3"):
        pcc = {"stateful-tlv": {"odl-pcep-ietf-stateful:stateful": {
            "lsp-update-capability": True, "odl-pcep-ietf-initiated:initiation": True}},
            "ip-address": ip, "state-sync": "synchronized"}
        mine = [lsp_json(l) for l in STATE["lsps"].values() if l["head"] == ip]
        if mine:
            pcc["reported-lsp"] = mine
        nodes.append({"node-id": f"pcc://{ip}", "network-topology-pcep:path-computation-client": pcc})
    return {"network-topology:topology": [{"topology-id": "pcep-topology", "node": nodes,
                                           "topology-types": {"network-topology-pcep:topology-pcep": {}}}]}


def rib():
    routes = []
    for a, b, aif, bif, mr, u7 in LINKS:
        unres = [{"priority": p, "bandwidth": b64(mr if p < 7 else u7)} for p in range(8)]
        routes.append({"path-id": 0, "route-key": "x", "attributes": {"link-attributes": {
            "max-reservable-bandwidth": b64(mr), "remote-ipv4-router-id": b, "admin-group": 0, "te-metric": 1,
            "max-link-bandwidth": b64(G), "metric": 1, "local-ipv4-router-id": a, "unreserved-bandwidth": unres}},
            "protocol-id": "ospf", "identifier": "0", "remote-node-descriptors": desc(b),
            "local-node-descriptors": desc(a),
            "link-descriptors": {"ipv4-interface-address": aif, "ipv4-neighbor-address": bif}})
    for ip in ("10.15.69.1", "10.15.69.2", "10.15.69.3"):
        routes.append({"path-id": 0, "route-key": "x", "attributes": {"node-attributes": {"ipv4-router-id": ip}},
                       "protocol-id": "ospf", "identifier": "0", "node-descriptors": desc(ip)})
    for ip, pf in PREFIXES:
        routes.append({"path-id": 0, "route-key": "x", "attributes": {"prefix-attributes": {"prefix-metric": 1}},
                       "protocol-id": "ospf", "identifier": "0",
                       "prefix-descriptors": {"ip-reachability-information": pf, "ospf-route-type": "intra-area"},
                       "advertising-node-descriptors": desc(ip)})
    return {"bgp-rib:loc-rib": {"tables": [
        {"afi": "bgp-linkstate:linkstate-address-family", "safi": "bgp-linkstate:linkstate-subsequent-address-family",
         "attributes": {"uptodate": True}, "bgp-linkstate:linkstate-routes": {"linkstate-route": routes}},
        {"afi": "bgp-types:ipv4-address-family", "safi": "bgp-types:unicast-subsequent-address-family",
         "attributes": {"uptodate": True}}]}}


def bgp():
    return {"openconfig-network-instance:protocols": {"protocol": [{
        "identifier": "openconfig-policy-types:BGP", "name": "project-1569",
        "bgp-openconfig-extensions:bgp": {
            "global": {"state": {"total-prefixes": 3, "router-id": "192.168.52.10", "as": 64569}},
            "neighbors": {"neighbor": [{
                "neighbor-address": "192.168.52.4",
                "timers": {"state": {"uptime": 159020}},
                "afi-safis": {"afi-safi": [
                    {"afi-safi-name": "openconfig-bgp-types:IPV4-UNICAST", "state": {"active": True}},
                    {"afi-safi-name": "bgp-openconfig-extensions:LINKSTATE", "state": {"active": True}}]},
                "state": {"session-state": "ESTABLISHED"}}]}}}]}}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/yang-data+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authed(self):
        want = "Basic " + base64.b64encode(b"admin:admin").decode()
        if self.headers.get("Authorization") != want:
            self.send(401, {"errors": {"error": [{"error-type": "protocol", "error-tag": "access-denied",
                                                  "error-message": "Unauthorized"}]}})
            return False
        return True

    def do_GET(self):
        if self.path.startswith("/_test/fail/"):
            STATE["fail_reads"] = int(self.path.rsplit("/", 1)[1])
            return self.send(200, {"ok": True})
        if not self.authed():
            return
        p = self.path
        with LOCK:
            if STATE["fail_reads"] > 0 and "loc-rib" in p:
                STATE["fail_reads"] -= 1
                return self.send(500, {"errors": {"error": [{"error-tag": "operation-failed",
                                                             "error-message": "simulated read failure"}]}})
            if "restconf-state/capabilities" in p:
                return self.send(200, {"ietf-restconf-monitoring:capabilities": {"capability": []}})
            if "/protocols" in p: return self.send(200, bgp())
            if "loc-rib" in p: return self.send(200, rib())
            if "topology=pcep-topology" in p: return self.send(200, pcep())
        self.send(404, {"errors": {"error": [{"error-tag": "data-missing", "error-message": "no such path " + p}]}})

    def do_POST(self):
        if not self.authed():
            return
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")["input"]
        rpc = self.path.rsplit(":", 1)[-1]
        head = body["node"].split("//")[1]
        name = body["name"]
        key = (head, name)
        args = body.get("arguments", {})
        ero = [s["ip-prefix"]["ip-prefix"].split("/")[0] for s in args.get("ero", {}).get("subobject", [])]
        out_ok = {"network-topology-pcep:output": {}}
        with LOCK:
            if "REJECT" in name:
                return self.send(400, {"errors": {"error": [{"error-type": "application", "error-tag": "invalid-value",
                                                             "error-message": "simulated rejection"}]}})
            if rpc == "add-lsp":
                if "GHOST" in name:
                    return self.send(200, out_ok)
                bw = args.get("bandwidth", {}).get("bandwidth")
                STATE["lsps"][key] = dict(
                    head=head, name=name, tail=args["endpoints-obj"]["ipv4"]["destination-ipv4-address"], ero=ero,
                    bw=struct.unpack(">f", base64.b64decode(bw))[0] if bw else 0.0, delegate=True,
                    admin=args["odl-pcep-ietf-stateful:lsp"]["administrative"], create=True,
                    plsp=1000 + len(STATE["lsps"]), tunnel=1000 + len(STATE["lsps"]), lspid=1)
            elif rpc == "update-lsp":
                l = STATE["lsps"].get(key)
                if not l:
                    return self.send(200, {"network-topology-pcep:output": {"failure": "unsent"}})
                l["ero"], l["admin"] = ero, args["odl-pcep-ietf-stateful:lsp"]["administrative"]
                if "bandwidth" in args:
                    l["bw"] = struct.unpack(">f", base64.b64decode(args["bandwidth"]["bandwidth"]))[0]
                l["lspid"] += 1
            elif rpc == "remove-lsp":
                if key not in STATE["lsps"] or not STATE["lsps"][key]["create"]:
                    return self.send(200, {"network-topology-pcep:output": {"failure": "unsent"}})
                del STATE["lsps"][key]
            if "NOACK" in name:
                return self.send(200, {"network-topology-pcep:output": {"failure": "no-ack"}})
        self.send(200, out_ok)


if __name__ == "__main__":
    seed()
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 18181), H).serve_forever()
