"""Flask routes for VoiceSOC."""
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import nmap
from flask import Flask, jsonify, render_template, request

import config
import model
import scanner
import summary
from intent import parse_command

app = Flask(__name__)

LATENCY_PATH = Path(__file__).resolve().parent / "metrics" / "latency.json"
MAX_LATENCY_RUNS = 200
_latency_lock = threading.Lock()

# Remembers the last scan so "explain" can talk about it. Phase 7 adds SQLite history.
STATE = {"last": None}


def log_latency(target, seconds, open_ports):
    """Append one scan-to-report time to metrics/latency.json and update the average."""
    with _latency_lock:
        try:
            data = json.loads(LATENCY_PATH.read_text())
        except (FileNotFoundError, ValueError):
            data = {"runs": []}
        data["runs"].append({
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "target": target,
            "seconds": seconds,
            "open_ports": open_ports,
        })
        data["runs"] = data["runs"][-MAX_LATENCY_RUNS:]
        times = [r["seconds"] for r in data["runs"]]
        data["average_seconds"] = round(sum(times) / len(times), 3)
        LATENCY_PATH.parent.mkdir(parents=True, exist_ok=True)
        LATENCY_PATH.write_text(json.dumps(data, indent=2))


def error(message, status):
    """Return a clean JSON error."""
    return jsonify({"error": message}), status


def run_scan(target):
    """Scan, score, and summarize one target. Returns the response dict."""
    started = time.perf_counter()
    ports = scanner.scan(target)             # raises TargetNotAllowed if blocked
    scored = model.predict_ports(ports)
    lines = summary.make_summary(scored, target)
    seconds = round(time.perf_counter() - started, 3)

    STATE["last"] = {"target": target, "table": scored}
    log_latency(target, seconds, len(scored))
    return {"intent": "scan", "target": target, "table": scored,
            "summary": lines, "scan_time_seconds": seconds}


@app.route("/")
def index():
    """Serve the dashboard page."""
    return render_template("index.html")


@app.route("/health")
def health():
    """Simple health check."""
    return jsonify({"status": "ok"})


@app.route("/api/command", methods=["POST"])
def api_command():
    """Take spoken text, parse the intent, run it, and return JSON."""
    body = request.get_json(silent=True) or {}
    text = (body.get("text") or "").strip()
    if not text:
        return error("Please type or speak a command.", 400)

    parsed = parse_command(text)
    intent, target = parsed["intent"], parsed["target"]

    if intent == "unknown":
        return error("I did not understand that. Try: scan localhost and tell me the riskiest port.", 400)

    if intent == "scan":
        try:
            return jsonify(run_scan(target))
        except scanner.TargetNotAllowed as exc:
            return error(str(exc), 403)
        except nmap.PortScannerTimeout:
            return error("The scan took too long and was stopped.", 504)
        except nmap.PortScannerError:
            return error("Nmap was not found or failed. Install Nmap from nmap.org and try again.", 500)

    if intent == "explain":
        last = STATE["last"]
        if not last:
            return error("There is no scan to explain yet. Run a scan first.", 400)
        return jsonify({"intent": "explain", "target": last["target"], "table": last["table"],
                        "summary": summary.explain_summary(last["table"]),
                        "scan_time_seconds": None})

    # compare_last and history arrive in Phase 7.
    return jsonify({"intent": intent, "target": target, "table": [],
                    "summary": ["This command needs scan history.", "It will work after Phase 7."],
                    "scan_time_seconds": None})


if __name__ == "__main__":
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
