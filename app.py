
import csv
import psutil
import sqlite3
from datetime import datetime
from flask import Flask, request, jsonify, render_template, send_file, session, redirect

app = Flask(__name__)
app.secret_key = "uait_secret_key"
DB = "uait.db"

# ─── DATABASE INIT ────────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS whitelist (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        app_name TEXT UNIQUE NOT NULL
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pid INTEGER,
        app_name TEXT,
        exe_path TEXT,
        status TEXT,
        timestamp TEXT
    )""")
    # Default admin user
    try:
        c.execute("INSERT INTO users (username, password) VALUES (?, ?)", ("admin", "admin123"))
    except sqlite3.IntegrityError:
        pass
    # Default whitelist entries
    defaults = ["python.exe", "python3", "flask", "chrome.exe", "Code.exe",
                "explorer.exe", "svchost.exe", "System", "Registry",
                "firefox.exe", "cmd.exe", "powershell.exe"]
    for app in defaults:
        try:
            c.execute("INSERT INTO whitelist (app_name) VALUES (?)", (app.lower(),))
        except sqlite3.IntegrityError:
            pass
    conn.commit()
    conn.close()

# ─── SUSPICIOUS TOOLS LIST ────────────────────────────────────────────────────
SUSPICIOUS = [
    "nmap", "wireshark", "metasploit", "netcat", "nc.exe",
    "mimikatz", "burpsuite", "hydra", "sqlmap", "aircrack",
    "tor.exe", "proxifier", "ngrok", "teamviewer", "anydesk",
    "putty.exe", "winscp.exe", "psexec.exe"
]

# ─── HELPERS ──────────────────────────────────────────────────────────────────
def get_whitelist():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT app_name FROM whitelist")
    wl = {row[0].lower() for row in c.fetchall()}
    conn.close()
    return wl

def classify(name):
    name_lower = name.lower().replace(".exe", "")
    for s in SUSPICIOUS:
        if s in name_lower:
            return "suspicious"
    return "unauthorized"

def log_alert(pid, name, path, status):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute(
        "INSERT INTO alerts (pid, app_name, exe_path, status, timestamp) VALUES (?,?,?,?,?)",
        (pid, name, path, status, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    )
    conn.commit()
    conn.close()

# ─── ROUTES ───────────────────────────────────────────────────────────────────
@app.route("/")
def home():
    if "user" not in session:
        return redirect("/login")
    return render_template("index.html")

@app.route("/login", methods=["GET"])
def login_page():
    return render_template("login.html")

@app.route("/login", methods=["POST"])
def login():
    data = request.json
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username=? AND password=?",
              (data["username"], data["password"]))
    user = c.fetchone()
    conn.close()
    if user:
        session["user"] = data["username"]
        return jsonify({"status": "success"})
    return jsonify({"status": "fail"})

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

# ─── SCAN ─────────────────────────────────────────────────────────────────────
@app.route("/scan", methods=["POST"])
def scan():
    if "user" not in session:
        return jsonify({"error": "unauthorized"}), 401

    whitelist = get_whitelist()
    results = []
    counts = {"authorized": 0, "suspicious": 0, "unauthorized": 0}

    for proc in psutil.process_iter(["pid", "name", "exe", "cpu_percent", "memory_info"]):
        try:
            info = proc.info
            name = info["name"] or "unknown"
            pid  = info["pid"]
            path = info["exe"] or "N/A"
            mem  = round(info["memory_info"].rss / (1024 * 1024), 2) if info["memory_info"] else 0

            name_lower = name.lower()
            if name_lower in whitelist:
                status = "authorized"
            else:
                status = classify(name)
                log_alert(pid, name, path, status)

            counts[status] += 1
            results.append({
                "pid": pid,
                "name": name,
                "path": path,
                "mem_mb": mem,
                "status": status
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return jsonify({"processes": results, "counts": counts})

# ─── ALERTS ───────────────────────────────────────────────────────────────────
@app.route("/alerts", methods=["GET"])
def get_alerts():
    if "user" not in session:
        return jsonify({"error": "unauthorized"}), 401
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 100")
    rows = c.fetchall()
    conn.close()
    alerts = [{"id": r[0], "pid": r[1], "name": r[2],
               "path": r[3], "status": r[4], "time": r[5]} for r in rows]
    return jsonify({"alerts": alerts})

@app.route("/alerts/dismiss/<int:alert_id>", methods=["DELETE"])
def dismiss_alert(alert_id):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("DELETE FROM alerts WHERE id=?", (alert_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "dismissed"})

# ─── WHITELIST ────────────────────────────────────────────────────────────────
@app.route("/whitelist", methods=["GET"])
def get_whitelist_route():
    if "user" not in session:
        return jsonify({"error": "unauthorized"}), 401
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT id, app_name FROM whitelist")
    rows = c.fetchall()
    conn.close()
    return jsonify({"whitelist": [{"id": r[0], "name": r[1]} for r in rows]})

@app.route("/whitelist/add", methods=["POST"])
def add_whitelist():
    data = request.json
    name = data.get("name", "").strip().lower()
    if not name:
        return jsonify({"status": "error", "message": "Empty name"}), 400
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    try:
        c.execute("INSERT INTO whitelist (app_name) VALUES (?)", (name,))
        conn.commit()
        status = "added"
    except sqlite3.IntegrityError:
        status = "exists"
    conn.close()
    return jsonify({"status": status})

@app.route("/whitelist/remove/<int:wid>", methods=["DELETE"])
def remove_whitelist(wid):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("DELETE FROM whitelist WHERE id=?", (wid,))
    conn.commit()
    conn.close()
    return jsonify({"status": "removed"})

# ─── REPORT ───────────────────────────────────────────────────────────────────
@app.route("/report", methods=["GET"])
def download_report():
    if "user" not in session:
        return redirect("/login")
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT pid, app_name, exe_path, status, timestamp FROM alerts ORDER BY id DESC")
    rows = c.fetchall()
    conn.close()

    path = "report.csv"
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["PID", "App Name", "Executable Path", "Status", "Timestamp"])
        writer.writerows(rows)
    return send_file(path, as_attachment=True)

# ─── MAIN ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    app.run(debug=True)

