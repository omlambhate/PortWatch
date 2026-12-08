# PortWatch: Web-Based Port Scanner

A Flask web app that scans a host for open, closed and filtered TCP ports, identifies the
service on each open port, rates its risk and suggests a fix.

**Problem:** users have no visibility of the open ports on their systems, which may lead to vulnerabilities.

## Features
- TCP connect scan with 200 worker threads
- Open / closed / filtered detection
- Service identification and banner grabbing
- Low / Medium / High risk rating with remediation advice
- Dashboard with counts and chart
- Scan history (SQLite) and CSV export
- Safe-use controls: consent checkbox, localhost/private-network restriction, 5000-port cap

## Run
```bash
pip install -r requirements.txt
python app.py        # open http://127.0.0.1:5000
```
To scan an external host you are authorized to test: `ALLOW_PUBLIC=1 python app.py`

## Test target
```bash
python -m http.server 8000   # then scan 127.0.0.1 with the common preset
```

## Ethical use
Scan only systems you own or have written permission to test. Unauthorized scanning may be illegal.

## Future scope
UDP and SYN scanning, CVE lookup by service version, scheduled scans with alerts,
subnet scanning, user accounts, PDF reports, Docker, REST API keys.
