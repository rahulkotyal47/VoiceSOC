"""Local dashboard for reviewing network service inventories."""
import csv
from io import StringIO
from ipaddress import ip_address

from flask import Flask, abort, jsonify, render_template, request
from psutil import AccessDenied

import config
from local_inventory import local_endpoints
from model import predict_ports


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
app.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1", "[::1]"]
MAX_SERVICES = 1000
REQUIRED_COLUMNS = {"port", "protocol", "service", "encrypted"}
INVENTORY_COLUMNS = ("port", "protocol", "service", "version", "encrypted")
DEMO_SERVICES = (
    {"port": 23, "protocol": "tcp", "service": "telnet", "version": "", "encrypted": "no"},
    {"port": 22, "protocol": "tcp", "service": "ssh", "version": "OpenSSH 9.9", "encrypted": "yes"},
    {"port": 443, "protocol": "tcp", "service": "https", "version": "nginx 1.27", "encrypted": "yes"},
)


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/api/local/endpoints")
def local_inventory():
    if not request.remote_addr or not ip_address(request.remote_addr).is_loopback:
        abort(403)
    try:
        response = jsonify({"endpoints": local_endpoints()})
    except (AccessDenied, OSError, RuntimeError):
        return jsonify({"error": "The OS socket inventory is unavailable to this process."}), 503

    response.cache_control.no_store = True
    return response


@app.get("/api/risk/demo")
def demo_risk():
    return jsonify({"services": predict_ports(DEMO_SERVICES)})


@app.post("/api/inventory/csv")
def import_csv():
    try:
        contents = request.get_data().decode("utf-8-sig")
        rows = csv.reader(StringIO(contents, newline=""), strict=True)
        columns = [field.strip().lower() for field in next(rows, [])]
        if not REQUIRED_COLUMNS.issubset(columns) or len(columns) != len(set(columns)):
            return jsonify({"error": "CSV needs unique port, protocol, service, and encrypted headers. Version is optional."}), 400

        records = []
        for row in rows:
            if not any(cell.strip() for cell in row):
                continue
            if len(row) != len(columns):
                return jsonify({"error": f"CSV line {rows.line_num} has the wrong number of fields."}), 400
            fields = dict(zip(columns, row))
            record = {column: fields.get(column, "").strip() for column in INVENTORY_COLUMNS}
            record["protocol"] = record["protocol"].lower()
            record["encrypted"] = record["encrypted"].lower()
            records.append(record)
            if len(records) > MAX_SERVICES:
                return jsonify({"error": f"Import at most {MAX_SERVICES} services at a time."}), 400
    except (UnicodeDecodeError, csv.Error):
        return jsonify({"error": "The file could not be read as UTF-8 CSV. Check its encoding and quoting."}), 400

    if not records:
        return jsonify({"error": "The CSV contains no service rows."}), 400
    return jsonify({"services": records})


@app.post("/api/risk")
def inventory_risk():
    records = request.get_json(silent=True)
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_SERVICES:
        return jsonify({"error": f"Provide a JSON array of 1 to {MAX_SERVICES} service records."}), 400

    inventory = []
    for index, record in enumerate(records, start=1):
        service = validate_service(record)
        if service is None:
            return jsonify({
                "error": f"Record {index} needs a port (1–65535), protocol (tcp or udp), "
                "service name, optional version, and encrypted (yes, no or unknown)."
            }), 400
        inventory.append(service)
    return jsonify({"services": predict_ports(inventory)})


def validate_service(record):
    if not isinstance(record, dict):
        return None
    port = record.get("port")
    protocol = record.get("protocol")
    service = record.get("service")
    version = record.get("version", "")
    encrypted = record.get("encrypted")
    if (
        type(port) is not int or not 1 <= port <= 65535
        or protocol not in ("tcp", "udp")
        or not isinstance(service, str) or not 1 <= len(service.strip()) <= 64
        or not isinstance(version, str) or len(version) > 120
        or encrypted not in ("yes", "no", "unknown")
    ):
        return None
    return {
        "port": port, "protocol": protocol, "service": service.strip(), "version": version.strip(),
        "encrypted": encrypted,
    }


@app.errorhandler(413)
def inventory_too_large(_error):
    return jsonify({"error": "The inventory exceeds 256 KB."}), 413


if __name__ == "__main__":
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
