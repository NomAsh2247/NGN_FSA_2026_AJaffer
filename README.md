# ODL TE console

A desktop front end for OpenDaylight (Karaf 0.20.x) that talks to ODL over RESTCONF. It:

- draws the **BGP-LS topology** (routers, links, prefixes) and the **PCEP LSPs** on a map,
- lets you **plan a path link by link** and check it against the reservable bandwidth,
- **creates, edits and deletes LSPs** with the PCEP `add-lsp`, `update-lsp` and `remove-lsp` RPCs,
- confirms every change by **reading it back** from ODL, and
- keeps a **cache** of the last good sync and an **audit log** of every request and action.

The repository has two scripts:

| File | Purpose |
|---|---|
| `odl_te_console.py` | the console (a tkinter GUI) |
| `mock_odl.py` | a small fake ODL with a built-in sample network, for trying the console without a lab |

---

## Requirements

| Item | Version / notes |
|---|---|
| Python | 3.9 or newer |
| `requests` | the only third-party package |
| `tkinter` | ships with Python on Windows and macOS (python.org installers); a separate package on Linux |
| OpenDaylight | Karaf 0.20.x with the RFC 8040 RESTCONF endpoints under `/rests/...` |
| ODL features | BGP with link-state (BGP-LS) and PCEP with stateful and PCE-initiated LSP support |

`mock_odl.py` needs only the Python standard library.

The console expects these names in ODL. They are constants near the top of the script, so change them if needed:

| Setting | Default | Meaning |
|---|---|---|
| `DEFAULT_URL` | `http://127.0.0.1:8181` | RESTCONF base URL |
| `TOPOLOGY_ID` | `pcep-topology` | PCEP topology that holds the PCCs and their LSPs |
| `BGP_INSTANCE` | `global-bgp` | OpenConfig network instance that holds the BGP configuration |
| `AUTO_SYNC_SECONDS` | `60` | auto-sync interval |
| `VERIFY_TRIES` / `VERIFY_DELAY` | `4` / `2.0` s | read-backs after a change before it is reported unconfirmed |
| `SETUP_PRIORITY` | `7` | priority at which link capacity is judged |

---

## Installation

### Linux (Debian / Ubuntu)

```bash
sudo apt install python3 python3-venv python3-tk
python3 -m venv .venv
source .venv/bin/activate
pip install requests
```

### macOS

```bash
brew install python python-tk
python3 -m venv .venv
source .venv/bin/activate
pip install requests
```

### Windows

Install Python 3.9+ from python.org (tkinter is included; keep "tcl/tk and IDLE" ticked in the installer), then:

```powershell
py -m venv .venv
.venv\Scripts\activate
pip install requests
```

### Check the install

```bash
python3 -c "import tkinter, requests; print('ok')"
```

If this prints `ok`, you are ready. A `ModuleNotFoundError: No module named 'tkinter'` means the OS package above is missing.

---

## Running the console

```bash
python3 odl_te_console.py [--url URL] [--rib-id NAME] [--insecure]
                          [--cache FILE] [--audit FILE] [--layout FILE]
```

| Option | Default | Meaning |
|---|---|---|
| `--url` | `http://127.0.0.1:8181` | ODL RESTCONF base URL (pre-fills the sign-in box) |
| `--rib-id` | auto-detected | BGP RIB / protocol name, needed only if ODL has more than one |
| `--insecure` | off | do not verify TLS certificates (self-signed `https://` ODL) |
| `--cache` | `odl_te_cache.json` | where the last good sync is stored |
| `--audit` | `odl_te_audit.log` | audit log |
| `--layout` | `odl_te_layout.json` | saved node positions |

At start-up a **Sign in** window asks for the ODL address, username and password. The password is kept only in memory and is never written to the cache or the audit log. If ODL is unreachable, **Use cached data only** opens the last successful sync read-only; changes stay disabled until ODL has been read successfully in the session.

### Files written

All three are created next to the script unless you override the path.

| File | Content |
|---|---|
| `odl_te_cache.json` | last fully successful sync (no credentials) |
| `odl_te_audit.log` | timestamped record of every RESTCONF request, sign-in and operator action |
| `odl_te_layout.json` | router positions on the map |

### Using it

- **Map:** drag a router to move it. **Show network load** colours links by their reserved share of reservable bandwidth. Click a router, link or LSP for details. **Sync now** reads ODL immediately, and **Auto-sync** repeats it every 60 s. _(It may be necessary to resize the layout window if it has been pushed to the side upon launch. Simply drag the pane from the very left to do so)_
- **New LSP:** in the **Pathing** pane pick a head-end (or click a router), click links to extend the path hop by hop, enter a name and bandwidth in Mbps, and press **Create LSP**. Names may use letters, digits, `_`, `-` and `.`, up to 48 characters. **Undo last hop** and **Clear path** fix mistakes.
- **Edit / delete:** select an LSP in the **LSPs** pane, then **Edit LSP** or **Delete LSP**. An update cannot change the destination.
- **Limits that come from PCEP, not the tool:**
  - An LSP can be edited only if it is *delegated* to ODL and the head-end advertised update support.
  - It can be deleted only if ODL created it (PCE-initiated). An LSP created on the router must be removed on the router. The text under the Edit and Delete buttons says which rule applies.
  - A head-end must have advertised PCE-initiated LSP support.
- Every change is followed by up to `VERIFY_TRIES` read-backs. The result is reported as confirmed, or as not confirmed with what ODL actually shows.

---

## The mock server (`mock_odl.py`) and its sample dataset

`mock_odl.py` imitates just enough of ODL for the console to sign in, sync, and create, update and delete LSPs, so you can learn the tool or test changes without a lab. Its data is a fixed sample network, kept in memory.

### Start it

```bash
python3 mock_odl.py            # listens on 127.0.0.1:18181
python3 mock_odl.py 8181       # or pick another port
```

Then start the console and sign in with:

| Field | Value |
|---|---|
| ODL address | `http://127.0.0.1:18181` |
| Username | `admin` |
| Password | `admin` |

Or pass the address on the command line: `python3 odl_te_console.py --url http://127.0.0.1:18181`.

Stopping and restarting the mock restores the original sample data, and the console's own cache and layout files are kept separately. Delete `odl_te_cache.json` and `odl_te_layout.json` for a completely fresh start.

### What it simulates

| Request | Behaviour |
|---|---|
| `GET .../restconf-state/capabilities` | sign-in check |
| `GET .../network-instance=.../protocols` | BGP state: ODL `192.168.52.10` (AS 64569) with an established neighbour `192.168.52.4`, link-state address family active, RIB/protocol name `project-1569` |
| `GET .../bgp-rib:bgp-rib/rib=.../loc-rib` | the BGP-LS routes: nodes, links and prefixes below |
| `GET .../topology=pcep-topology` | the three PCCs and their reported LSPs |
| `POST .../operations/network-topology-pcep:add-lsp` / `update-lsp` / `remove-lsp` | change the in-memory LSP table; the next read shows the result |
| anything else | 404 with `data-missing` |

HTTP Basic auth `admin:admin` is required on everything except the `/_test/` hook below. A wrong or missing login returns 401.

### Sample dataset

**Routers.** Three, with OSPF router IDs `10.15.69.1`, `.2` and `.3`. The console names them **R1**, **R2** and **R3** from the last octet. All three are PCCs, are `synchronized`, and advertise both LSP update and PCE-initiated LSP support, so each can be a head-end.

**Links.** A triangle, with each link present in both directions:

| Link | Interface addresses | Reservable bandwidth | Free at priority 7 |
|---|---|---|---|
| R1 – R2 | R1 `10.1.2.1`, R2 `10.1.2.2` | 1 Gbps | R1→R2 1 Gbps, **R2→R1 100 Mbps** |
| R2 – R3 | R2 `10.2.3.1`, R3 `10.2.3.2` | 1 Gbps | R2→R3 1 Gbps, **R3→R2 100 Mbps** |
| R1 – R3 | R1 `10.3.1.2`, R3 `10.3.1.1` | **1 Mbps** | 1 Mbps both ways |

Every link has IGP metric and TE metric 1. The R1–R3 link is deliberately tiny, so a direct R1↔R3 LSP of any real size fails the capacity check and you must route around via R2.

**Prefixes.**

- R1: `192.168.52.0/24`, `10.1.2.0/30`, `10.3.1.0/30`, `10.15.69.1/32`
- R2: `10.1.2.0/30`, `10.2.3.0/30`, `10.15.69.2/32`
- R3: `10.2.3.0/30`, `10.3.1.0/30`, `10.15.69.3/32`

**One pre-existing LSP in the mock.**

| Field | Value |
|---|---|
| Name | `R3_t9651` |
| Head-end → destination | R3 → R1 |
| Route | R3 → R2 → R1 (via `10.2.3.1`, `10.1.2.1`, `10.15.69.1`) |
| Bandwidth | 900 Mbps |
| Delegated to ODL | no |
| Created by | the router (PCC-initiated) |

It is the reason the R2→R1 and R3→R2 directions have only 100 Mbps free. Because it is not delegated and not created by ODL, the console shows it but **disables Edit and Delete** with an explanation. This is a good way to see the permission rules in action.

LSPs you create through the console are stored as delegated and ODL-created, so they can be edited and deleted.

### Failure hooks for testing

The mock can misbehave on demand, to exercise the console's error handling and the confirmation step:

| Trigger | Effect |
|---|---|
| LSP name contains `REJECT` | the RPC returns HTTP 400 `invalid-value` |
| LSP name contains `GHOST` | `add-lsp` returns success but the LSP never appears, so the read-back reports it as not confirmed |
| LSP name contains `NOACK` | the RPC applies the change but returns `failure: no-ack` |
| `update-lsp` or `remove-lsp` on an LSP that is unknown (or, for remove, not ODL-created) | returns `failure: unsent` |
| `GET /_test/fail/N` (no auth) | the next N reads of the BGP-LS RIB return HTTP 500, so you can watch a sync fail while the cache keeps the last good data |

For example, to make the next two syncs fail:

```bash
curl http://127.0.0.1:18181/_test/fail/2
```

### Limits of the mock

- Plain HTTP on `127.0.0.1` only, with one fixed login. Do not use `--insecure`; it only matters for HTTPS.
- State lives in memory and resets when the process restarts.
- The BGP-LS link bandwidth figures are static: adding an LSP in the mock does not change the free capacity the mock reports.
- It implements only the requests listed above. It is a test aid, not a model of ODL's behaviour.

---

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `tkinter is not installed` at start-up | install `python3-tk` (Linux) or `python-tk` (Homebrew), see Installation |
| `This tool needs the 'requests' package` | `pip install requests` in the active environment |
| "ODL rejected that username or password" | 401/403 from ODL: check the credentials |
| "ODL unreachable" | wrong address or port, or ODL is not running; use **Use cached data only** to browse the last sync |
| Edit / Delete greyed out | the LSP is not delegated or not created by ODL, the head-end lacks the capability, or no sync has succeeded yet this session; the text under the buttons says which |
| A change shows as not confirmed | ODL accepted the request but the read-back did not match; press **Sync now** and check `odl_te_audit.log` |
| Self-signed HTTPS certificate error | start with `--insecure` |

The audit log records every REST call with its status and error text, and is the first place to look when something fails.
