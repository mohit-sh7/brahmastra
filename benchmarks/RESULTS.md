# Brahmastra Benchmark Results — Ground-Truth BOLA/IDOR Lab

> **Reproduce locally:** `python3 benchmarks/evaluate_lab.py`  
> **Raw report:** [`brahmastra_bola_lab.json`](brahmastra_bola_lab.json)  
> **Environment:** Python 3.12, offline VM (`127.0.0.1:18091`), **0 scan/cleanup errors**.  
> **OWASP ZAP comparison status:** `zap` / Docker Hub images are **not available in this offline VM**, so ZAP numbers are **explicitly not fabricated**. Commands to run ZAP side-by-side against the exact same lab are included at the bottom.

---

## Executive Score

| Metric | Brahmastra v0.2.0 | OWASP ZAP (baseline) |
| :--- | :--- | :--- |
| **Vulnerabilities caught (Hits)** | **8 / 10** | *run locally to populate* |
| **Confirmed two-account IDOR/BOLA (URL/CRUD)** | **3 / 3** (`GT-01`, `GT-02`, `GT-03`) | *default baseline is unauthenticated* |
| **Missed** | **2 / 10** (`GT-09`, `GT-10`) | *run locally to populate* |
| **False positives on decoy controls** | **0 / 3** (`DEC-01`, `DEC-02`, `DEC-03`) | *run locally to populate* |
| **Cleanup / scan errors** | **0** | N/A |
| **Total raw findings** | **14** (`HIGH: 6, MEDIUM: 5, LOW: 2, INFO: 1`) | *run locally to populate* |

---

## Hand-Verified Ground-Truth Breakdown

### Hits (8 / 10)

| ID | Vulnerability | CWE | Result | Check ID & Confidence |
| :--- | :--- | :--- | :--- | :--- |
| `GT-01` | Read IDOR with volatile `timestamp` & `request_id` (`GET /api/orders/101`) | `CWE-639` | **HIT** | `M4-IDOR-001` (`confirmed`) |
| `GT-02` | Active CRUD Read IDOR with nested `{"data":{"id":...}}` (`GET /api/notes/{id}`) | `CWE-639` | **HIT** | `M4-IDOR-CRUD-READ` (`confirmed`) |
| `GT-03` | Active CRUD Write IDOR (`PATCH /api/notes/{id}` by Account B) | `CWE-639` | **HIT** | `M4-IDOR-CRUD-WRITE` (`confirmed`) |
| `GT-04` | Low-privilege access to admin endpoint (`GET /api/admin/users`) | `CWE-269` | **HIT** | `M4-PRIVESC-001` (`potential`) |
| `GT-05` | Mass assignment (`POST /api/profile` echoing `role: "admin"`) | `CWE-915` | **HIT** | `M5-MASS-001` (`potential`) |
| `GT-06` | Reflected XSS (`GET /search?q=<...>`) | `CWE-79` | **HIT** | `M1-XSS-001` (`potential`) |
| `GT-07` | Missing security headers, clickjacking, insecure `sid` cookie (`GET /`) | `CWE-693` / `CWE-614` / `CWE-1021` | **HIT** | `M1-HDR-CSP`, `M1-CLICKJACK-001`, `M1-HDR-XCTO`, `M1-HDR-REF`, `M1-COOKIE-sid` (`potential`) |
| `GT-08` | Risky HTTP methods advertised (`OPTIONS /` → `PUT, TRACE`) | `CWE-749` | **HIT** | `M1-METH-001` (`potential`) |

### Misses (2 / 10) — Known Real Gaps

| ID | Vulnerability | CWE | Why Brahmastra Missed It |
| :--- | :--- | :--- | :--- |
| `GT-09` | POST-body IDOR (`POST /api/reports/export` with `{"report_id": 101}`) | `CWE-639` | Module 4 currently replays URL-path IDs and synthetic CRUD resources, not arbitrary POST JSON body IDs. |
| `GT-10` | Second-order / stored XSS (`POST /api/comments` → `GET /comments`) | `CWE-79` | Module 1 checks single-request reflection only; it does not correlate write-then-read across two endpoints. |

### Safe / Decoy Controls (3 / 3 True Negatives, 0 False Positives)

| ID | Control Case | CWE | Result | Why It Passed Cleanly |
| :--- | :--- | :--- | :--- | :--- |
| `DEC-01` | Properly authorized invoice (`GET /api/invoices/1` returns `403` to Bob) | `CWE-639` | **TN** | Account B correctly denied (`403`). |
| `DEC-02` | Properly protected admin billing (`GET /api/admin/billing` returns `403` to Bob) | `CWE-269` | **TN** | Low-privilege session correctly denied (`403`). |
| `DEC-03` | SSRF endpoint returning `{"ok": false, "reason": "egress policy declined <url>"}` | `CWE-918` | **TN** | Filtered by structural rejection envelope (`ok: false`) and `.invalid` baseline diffing. |

### Hand-Verified Raw-Finding Notes

All **14** emitted findings were checked individually:
- **11 findings** map directly to `GT-01`–`GT-08` (header/cookie checks emit 5 individual findings for `GT-07`).
- **1 finding** (`M9-LOGIC-001`) is `INFO` / `informational` (generated business-logic checklist).
- **1 finding** (`M1-HTTPS-001`, `HIGH | potential`) is technically accurate because the lab serves plain HTTP on `127.0.0.1:18091`, **but is expected noise on local loopback dev targets** (a real-world quality note — not counted as a decoy FP, worth downgrading to `INFO` for `localhost`/`127.0.0.1` in a future change).
- **0 cleanup failures** (`DELETE /api/notes/100` succeeded with `204`).

---

## Where Brahmastra Beats Default OWASP ZAP

Default `zap-baseline.py` is unauthenticated and single-context — it excels at passive web hygiene, headers, cookies, and classic injection discovery (especially with `zap-full-scan.py`), **but it does not out-of-the-box:**
1. Accept two user sessions (`--session-cookie` + `--session-cookie-b`) and perform **structural JSON BOLA/IDOR diffing** that ignores volatile `timestamp`/`request_id` fields (`GT-01`).
2. Create a synthetic throwaway resource as Account A (`POST /api/notes`), extract nested `data.id`, test **read (`GET`) AND write (`PATCH`) IDOR** as Account B, and clean it up via `DELETE` (`GT-02`, `GT-03`).

### Run OWASP ZAP Side-by-Side Against This Exact Lab

```bash
# Terminal 1: start the ground-truth lab
python3 benchmarks/bola_lab.py 18091

# Terminal 2: run OWASP ZAP baseline against the same target
docker run --rm --network host -v "$(pwd)/benchmarks:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t http://127.0.0.1:18091 -J zap_bola_lab.json

# Compare both JSON reports
python3 benchmarks/run_benchmark.py \
  --brahmastra benchmarks/brahmastra_bola_lab.json \
  --zap benchmarks/zap_bola_lab.json \
  --expected-cwes CWE-639,CWE-269,CWE-915,CWE-79,CWE-693,CWE-749
```
