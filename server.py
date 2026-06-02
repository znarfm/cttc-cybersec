from flask import Flask, request, jsonify, render_template
import time
from mitigator import BruteForceMitigator
from threat_types import MitigationStatus

app = Flask(__name__)

# Initialize mitigator: 3 failures in 10s -> block for 5s
mitigator = BruteForceMitigator(max_failures=3, window_seconds=10.0, block_duration=5.0)

# In-memory server security logs
security_logs = []

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    simulated_ip = data.get("simulated_ip", "").strip()

    # Fallback to actual request remote address if simulated_ip not provided
    ip = simulated_ip if simulated_ip else request.remote_addr

    # Hardcoded credential validation
    is_success = (username == "admin" and password == "password123")

    # Process via sliding window log mitigator
    response = mitigator.process_attempt(ip, username, is_success)

    # Log details
    log_entry = {
        "timestamp": time.time(),
        "ip": ip,
        "username": username,
        "attempt": "SUCCESS" if is_success else "FAILURE",
        "status": response.status.value,
        "remaining_attempts": response.remaining_attempts,
        "blocked_until": response.blocked_until
    }
    security_logs.append(log_entry)

    # Keep logs size bounded (last 100 entries)
    if len(security_logs) > 100:
        security_logs.pop(0)

    # Build response data
    return jsonify({
        "status": response.status.value,
        "remaining_attempts": response.remaining_attempts,
        "blocked_until": response.blocked_until,
        "is_success": is_success
    })

@app.route("/api/logs", methods=["GET"])
def get_logs():
    return jsonify(security_logs)

@app.route("/api/clear", methods=["POST"])
def clear_state():
    global security_logs
    security_logs = []
    # Clear mitigator states
    mitigator.failed_logs.clear()
    mitigator.active_blocks.clear()
    return jsonify({"message": "State cleared successfully"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
