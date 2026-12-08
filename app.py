import csv
import io
import json
import os
import sqlite3
from datetime import datetime

from flask import Flask, Response, jsonify, render_template, request

import scanner

app = Flask(__name__)
DB = os.path.join(os.path.dirname(__file__), "scans.db")
# Set ALLOW_PUBLIC=1 only if you are authorized to scan external hosts.
LOCAL_ONLY = os.environ.get("ALLOW_PUBLIC") != "1"


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY, host TEXT, ip TEXT, ts TEXT, data TEXT)""")
    return con


@app.route("/")
def index():
    return render_template("index.html", local_only=LOCAL_ONLY)


@app.post("/api/scan")
def api_scan():
    body = request.get_json(silent=True) or {}
    if not body.get("consent"):
        return jsonify(error="Confirm you are authorized to scan this target."), 400
    host = (body.get("host") or "").strip()
    if not host:
        return jsonify(error="Enter a host or IP address."), 400
    try:
        ports = scanner.parse_ports(body.get("ports"))
        result = scanner.run_scan(host, ports, localnet_only=LOCAL_ONLY)
    except PermissionError as e:
        return jsonify(error=str(e)), 403
    except ValueError as e:
        return jsonify(error=str(e)), 400
    result["ts"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db() as con:
        cur = con.execute("INSERT INTO scans(host, ip, ts, data) VALUES(?,?,?,?)",
                          (host, result["ip"], result["ts"], json.dumps(result)))
        result["id"] = cur.lastrowid
    return jsonify(result)


@app.get("/api/history")
def history():
    with db() as con:
        rows = con.execute("SELECT id, host, ts, data FROM scans ORDER BY id DESC LIMIT 20")
        return jsonify([{"id": r["id"], "host": r["host"], "ts": r["ts"],
                         "summary": json.loads(r["data"])["summary"]} for r in rows])


@app.get("/api/scan/<int:sid>")
def get_scan(sid):
    with db() as con:
        row = con.execute("SELECT data, id FROM scans WHERE id=?", (sid,)).fetchone()
    if not row:
        return jsonify(error="Scan not found."), 404
    data = json.loads(row["data"])
    data["id"] = row["id"]
    return jsonify(data)


@app.get("/api/export/<int:sid>.csv")
def export_csv(sid):
    with db() as con:
        row = con.execute("SELECT data FROM scans WHERE id=?", (sid,)).fetchone()
    if not row:
        return jsonify(error="Scan not found."), 404
    data = json.loads(row["data"])
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["port", "state", "service", "risk", "advice", "banner"])
    for r in data["results"]:
        w.writerow([r[k] for k in ("port", "state", "service", "risk", "advice", "banner")])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=scan_{sid}.csv"})


if __name__ == "__main__":
    app.run(debug=False, port=5000)
