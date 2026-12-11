import csv
import io
import json
import os
import secrets
import sqlite3
import statistics
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, jsonify, request, session, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.getenv("DATA_DIR", os.path.join(BASE, "data"))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "soc_dashboard.db")
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
def load_session_secret():
    # Every Gunicorn worker must use the same key to sign session cookies.
    configured = os.getenv("SECRET_KEY")
    if configured:
        return configured
    secret_path = os.path.join(DATA_DIR, ".session_secret")
    try:
        with open(secret_path, "x", encoding="utf-8") as handle:
            handle.write(secrets.token_urlsafe(48))
    except FileExistsError:
        pass
    with open(secret_path, "r", encoding="utf-8") as handle:
        value = handle.read().strip()
    if not value:
        raise RuntimeError("Session secret file is empty; set SECRET_KEY in Render environment.")
    return value

app.config.update(
    SECRET_KEY=load_session_secret(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("RENDER", "") == "true",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def now():
    return datetime.now(timezone.utc).isoformat()

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'analyst',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, source TEXT NOT NULL,
          event_type TEXT NOT NULL, source_ip TEXT NOT NULL, username TEXT NOT NULL,
          asset TEXT NOT NULL, message TEXT NOT NULL, severity TEXT NOT NULL,
          risk_score INTEGER NOT NULL, confidence REAL NOT NULL, status TEXT NOT NULL DEFAULT 'open',
          mitre TEXT NOT NULL, recommendation TEXT NOT NULL, bytes_out REAL NOT NULL DEFAULT 0, is_demo INTEGER NOT NULL DEFAULT 0,
          detection_reasons TEXT NOT NULL DEFAULT '[]'
        );
        CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_events_status ON events(status);
        CREATE TABLE IF NOT EXISTS audit_log(
          id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL,
          detail TEXT NOT NULL, created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id)
        );
        """)
        columns = {row[1] for row in con.execute("PRAGMA table_info(events)")}
        if "bytes_out" not in columns:
            con.execute("ALTER TABLE events ADD COLUMN bytes_out REAL NOT NULL DEFAULT 0")
        if "detection_reasons" not in columns:
            con.execute("ALTER TABLE events ADD COLUMN detection_reasons TEXT NOT NULL DEFAULT '[]'")
        if con.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0:
            seed_events(con)
        if os.getenv("BOOTSTRAP_ADMIN_EMAIL") and os.getenv("BOOTSTRAP_ADMIN_PASSWORD"):
            email = os.environ["BOOTSTRAP_ADMIN_EMAIL"].strip().lower()
            con.execute("INSERT OR IGNORE INTO users(email,password_hash,role,created_at) VALUES(?,?,?,?)",
                        (email, generate_password_hash(os.environ["BOOTSTRAP_ADMIN_PASSWORD"]), "admin", now()))

def seed_events(con):
    samples = [
      ("authentication","203.0.113.45","admin","vpn-gateway-01","Repeated failed administrator logins from unfamiliar IP", "critical",94,.96,"T1110","Block source IP, verify account and enforce MFA"),
      ("network","198.51.100.23","svc-backup","db-prod-02","Unexpected outbound transfer volume outside maintenance window","high",82,.89,"T1041","Isolate host if confirmed; inspect egress and backup jobs"),
      ("endpoint","192.0.2.88","j.smith","workstation-14","Suspicious PowerShell execution with encoded command arguments","high",79,.91,"T1059.001","Collect endpoint triage data and review process ancestry"),
      ("vulnerability","10.0.4.12","system","web-app-01","Internet-facing asset reports a known exploited vulnerability","critical",96,.98,"T1190","Prioritize emergency patching and restrict exposure"),
      ("authentication","203.0.113.45","analyst","vpn-gateway-01","Multiple failed logins followed by a successful session","critical",91,.94,"T1078","Revoke sessions, reset credentials and inspect MFA events"),
      ("dns","198.51.100.71","unknown","dns-resolver-01","Repeated DNS requests to a newly observed suspicious domain","medium",61,.76,"T1071.004","Review DNS telemetry and block only after validation"),
      ("firewall","192.0.2.140","unknown","edge-firewall-01","Port scan pattern across multiple internal services","medium",58,.82,"T1046","Rate-limit source and check exposed services"),
      ("endpoint","10.0.8.33","m.lee","laptop-33","Unusual privilege escalation attempt on endpoint","high",77,.87,"T1068","Review privilege changes and endpoint alerts"),
      ("authentication","198.51.100.90","r.patel","identity-provider","Login from a new geography at an unusual hour","medium",54,.69,"T1078","Verify with user and review session risk"),
      ("network","10.0.2.20","system","proxy-01","Large outbound data transfer detected","low",32,.64,"T1041","Compare with normal business traffic baseline"),
      ("vulnerability","10.0.4.18","system","api-prod-02","Critical package vulnerability detected in asset inventory","high",85,.93,"T1190","Patch affected dependency and validate deployment"),
      ("authentication","203.0.113.99","guest","sso-01","Password spray pattern across multiple accounts","critical",92,.97,"T1110.003","Throttle authentication and investigate affected accounts"),
    ]
    for i, s in enumerate(samples):
        con.execute("""INSERT INTO events(timestamp,source,event_type,source_ip,username,asset,message,severity,risk_score,confidence,status,mitre,recommendation,is_demo)
        VALUES(?,?,?,?,?,?,?,?,?,?,? ,?,?,1)""",
        (datetime.now(timezone.utc).isoformat(), s[0],s[0],s[1],s[2],s[3],s[4],s[5],s[6],s[7],"open",s[8],s[9]))

def analyze_event(payload, historical=None):
    text = " ".join(str(payload.get(k, "")) for k in ("event_type","message","source","username")).lower()
    score, reasons, mitre = 12, [], "T1046"
    # Explainable heuristic coverage across common SOC telemetry families.
    rules = [
      (("password spray","spray attack","brute force","repeated failed","failed login","authentication failure"),48,"T1110","Credential attack / brute-force indicators"),
      (("credential stuffing","stolen credentials","password reuse"),42,"T1110","Credential-stuffing indicators"),
      (("phishing","credential harvest","malicious attachment","spoofed sender","suspicious email","email impersonation"),42,"T1566","Phishing / social-engineering indicators"),
      (("ransomware","encrypted files","mass file rename","ransom note","shadow copy deletion"),55,"T1486","Ransomware / destructive encryption indicators"),
      (("malware","trojan","backdoor","rootkit","malicious payload","suspicious binary"),44,"T1204","Malware / payload indicators"),
      (("powershell","encoded command","script execution","wscript","cscript","bash -c"),38,"T1059.001","Suspicious command or script execution"),
      (("privilege escalation","root access","admin elevation","sudoers","token impersonation"),42,"T1068","Privilege escalation indicators"),
      (("data exfiltration","large outbound","unexpected outbound","data transfer","sensitive files uploaded"),42,"T1041","Possible data exfiltration"),
      (("known exploited","kev","critical vulnerability","cve-","unpatched vulnerability"),45,"T1190","Exploitable vulnerability / exposed application"),
      (("port scan","scan across","reconnaissance","service discovery"),30,"T1046","Network scanning / reconnaissance"),
      (("suspicious domain","command and control","c2 beacon","beaconing","dns tunneling"),44,"T1071","Command-and-control / DNS abuse indicators"),
      (("sql injection","union select","drop table","database injection"),48,"T1190","Possible SQL injection / database attack"),
      (("<script>","cross-site scripting","xss payload","javascript injection"),38,"T1189","Possible cross-site scripting payload"),
      (("../","directory traversal","path traversal","etc/passwd"),42,"T1006","Path traversal / sensitive file access"),
      (("denial of service","ddos","syn flood","http flood","traffic flood"),42,"T1498","Denial-of-service traffic pattern"),
      (("lateral movement","remote service creation","psexec","wmic remote"),42,"T1021","Lateral movement indicators"),
      (("persistence","scheduled task created","new startup item","registry run key"),35,"T1547","Persistence mechanism indicators"),
      (("log cleared","audit log disabled","event log cleared","defense evasion"),42,"T1070","Log tampering / defense-evasion indicators"),
      (("unusual cloud api","iam policy changed","access key created","public bucket","cloud privilege"),40,"T1098","Cloud identity or configuration risk"),
      (("container escape","privileged container","kubernetes secret","docker socket"),48,"T1611","Container / Kubernetes security indicators"),
      (("cryptominer","crypto mining","xmrig","mining pool"),44,"T1496","Cryptocurrency mining / resource hijacking"),
      (("impossible travel","unusual geography","new geography","mfa fatigue","push bombing"),30,"T1078","Suspicious identity access context"),
      (("insider threat","bulk download","unusual data access","off-hours access"),28,"T1039","Potential insider or unusual data-access activity"),
    ]

      (("ssh brute force","ssh authentication failure","repeated ssh login"),42,"T1110","SSH brute-force activity"),
      (("rdp brute force","repeated rdp","remote desktop login failure"),40,"T1110","RDP password-guessing activity"),
      (("web shell","webshell","asp/aspx shell","php shell"),48,"T1505.003","Web-shell or server-side persistence"),
      (("secret exposed","api key leaked","private key exposed","hardcoded credential"),48,"T1552","Exposed secrets or credentials"),
      (("ssrf","server-side request forgery","metadata endpoint access"),46,"T1190","Possible SSRF / cloud metadata access"),
      (("xxe","xml external entity","external entity expansion"),45,"T1190","Possible XML external entity attack"),
      (("unsafe deserialization","deserialization exploit","pickle payload"),45,"T1190","Unsafe deserialization indicators"),
      (("api rate limit exceeded","api abuse","excessive api requests"),32,"T1499","API abuse / application resource exhaustion"),
      (("account takeover","new device login","session hijack","cookie replay"),42,"T1078","Account takeover or session misuse"),
      (("session fixation","stolen session cookie","token replay"),44,"T1550","Session or token replay indicators"),
      (("dns amplification","amplification attack","udp reflection"),44,"T1498","Reflection / amplification denial-of-service"),
      (("rogue dhcp","unauthorized dhcp server","dhcp offer anomaly"),38,"T1557","Possible rogue DHCP / network interception"),
      (("arp spoof","arp poisoning","duplicate ip address"),40,"T1557","ARP spoofing / local network interception"),
      (("tls certificate expired","invalid certificate chain","certificate mismatch","self-signed certificate"),28,"T1587","TLS certificate trust anomaly"),
      (("supply chain compromise","malicious package","typosquatted package","dependency confusion"),46,"T1195","Software supply-chain compromise indicators"),
      (("usb mass storage","removable media copy","usb data transfer"),30,"T1052","Possible removable-media data transfer"),
      (("backup deletion","delete backups","backup repository wiped"),48,"T1490","Backup destruction / recovery inhibition"),
      (("security agent stopped","edr disabled","antivirus disabled","sensor tampering"),46,"T1562","Security tooling impairment"),
      (("admin panel exposed","publicly exposed admin","unauthenticated admin"),35,"T1190","Exposed administrative interface"),
      (("bot traffic","automated scraping","credential validation bot"),30,"T1595","Automated bot / application probing"),
    for words, points, technique, reason in rules:
        if any(w in text for w in words):
            score += points
            reasons.append(reason)
            mitre = technique
    try:
        failed = int(payload.get("failed_attempts", 0) or 0)
        if failed >= 5:
            score += min(25, failed * 3)
            reasons.append(f"Elevated failed-attempt count ({failed})")
            mitre = "T1110"
    except (ValueError, TypeError):
        pass
    # Robust outlier scoring for numeric telemetry; no training data is required.
    try:
        volume = float(payload.get("bytes_out", 0) or 0)
        if volume > 50_000_000:
            score += 25
            reasons.append("Outbound volume exceeds 50 MB")
            mitre = "T1041"
        elif volume > 10_000_000:
            score += 12
            reasons.append("Elevated outbound volume")
    except (ValueError, TypeError):
        pass
    if historical and len(historical) >= 5:
        try:
            values = [float(v) for v in historical if v is not None]
            current = float(payload.get("bytes_out", 0) or 0)
            if len(values) >= 5 and current > 0:
                med = statistics.median(values)
                deviations = [abs(v-med) for v in values]
                mad = statistics.median(deviations) or 1
                robust_z = 0.6745 * abs(current-med) / mad
                if robust_z >= 3.5:
                    score += 18
                    reasons.append("Robust statistical anomaly against recent baseline")
        except (ValueError, TypeError, statistics.StatisticsError):
            pass
    score = max(0, min(100, score))
    severity = "critical" if score >= 85 else "high" if score >= 70 else "medium" if score >= 45 else "low"
    confidence = round(min(.99, .55 + len(reasons)*.11 + score/500), 2)
    recommendation = {
      "critical":"Escalate immediately; preserve evidence, contain affected assets and verify the incident.",
      "high":"Investigate promptly; validate indicators and apply targeted containment if confirmed.",
      "medium":"Correlate with surrounding events and verify whether activity is expected.",
      "low":"Monitor and compare with the normal activity baseline."
    }[severity]
    return score, severity, confidence, mitre, recommendation, reasons

def require_auth(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify(error="Authentication required"), 401
        return fn(*args, **kwargs)
    return wrapped

def audit(con, action, detail):
    con.execute("INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)",
                (session.get("user_id"), action, detail[:500], now()))

@app.get("/")
def home():
    return send_from_directory(BASE, "index.html")

@app.get("/health")
def health():
    return jsonify(status="ok", service="soc-dashboard", timestamp=now())

@app.get("/favicon.ico")
def favicon():
    from flask import Response
    return Response(status=204)

@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email","")).strip().lower()
    password = str(data.get("password",""))
    if len(email) > 254 or email.count("@") != 1 or "." not in email.rsplit("@", 1)[-1] or len(password) < 10:
        return jsonify(error="Enter a valid email address and a password of at least 10 characters."), 400
    if len(password) > 256:
        return jsonify(error="Password must be 256 characters or fewer."), 400
    try:
        with db() as con:
            cur = con.execute("INSERT INTO users(email,password_hash,role,created_at) VALUES(?,?,?,?)",
                              (email,generate_password_hash(password),"analyst",now()))
            session.clear(); session["user_id"] = cur.lastrowid; session["email"] = email
            session["role"] = "analyst"; session.permanent = True
            audit(con,"register","New analyst account")
        return jsonify(user={"email":email,"role":"analyst"})
    except sqlite3.IntegrityError:
        return jsonify(error="An account with this email already exists."), 409

@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email","")).strip().lower()
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
        if not user or not check_password_hash(user["password_hash"],str(data.get("password",""))):
            return jsonify(error="Incorrect email or password."), 401
        session.clear(); session["user_id"]=user["id"]; session["email"]=user["email"]
        session["role"]=user["role"]; session.permanent=True
        audit(con,"login","Successful login")
    return jsonify(user={"email":user["email"],"role":user["role"]})

@app.post("/api/auth/logout")
@require_auth
def logout():
    with db() as con: audit(con,"logout","User signed out")
    session.clear()
    return jsonify(ok=True)

@app.get("/api/auth/me")
def me():
    if not session.get("user_id"): return jsonify(user=None)
    return jsonify(user={"email":session.get("email"),"role":session.get("role")})

@app.get("/api/dashboard")
@require_auth
def dashboard():
    with db() as con:
        rows = con.execute("SELECT severity,COUNT(*) n FROM events GROUP BY severity").fetchall()
        totals = {r["severity"]:r["n"] for r in rows}
        total = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        open_count = con.execute("SELECT COUNT(*) FROM events WHERE status='open'").fetchone()[0]
        critical = con.execute("SELECT COUNT(*) FROM events WHERE severity='critical' AND status='open'").fetchone()[0]
        avg = con.execute("SELECT COALESCE(ROUND(AVG(risk_score)),0) FROM events WHERE status='open'").fetchone()[0]
        trend = con.execute("""SELECT substr(timestamp,1,10) day,COUNT(*) count,
            SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) serious
            FROM events GROUP BY day ORDER BY day DESC LIMIT 7""").fetchall()
        sources = con.execute("SELECT source,COUNT(*) count FROM events GROUP BY source ORDER BY count DESC LIMIT 8").fetchall()
        recent = con.execute("SELECT * FROM events ORDER BY timestamp DESC,id DESC LIMIT 8").fetchall()
    return jsonify(metrics={"total_events":total,"open_incidents":open_count,"critical_open":critical,
        "average_risk":avg,"severity":totals},trend=[dict(x) for x in reversed(trend)],
        sources=[dict(x) for x in sources],recent=[dict(x) for x in recent])

@app.get("/api/events")
@require_auth
def events():
    where, args = [], []
    for key in ("severity","status","source"):
        value=request.args.get(key)
        if value and value.lower()!="all": where.append(key+"=?"); args.append(value.lower() if key=="severity" or key=="status" else value)
    q=request.args.get("q","").strip()
    if q:
        where.append("(message LIKE ? OR source_ip LIKE ? OR username LIKE ? OR asset LIKE ?)")
        args += [f"%{q}%"]*4
    sql="SELECT * FROM events"+(" WHERE "+" AND ".join(where) if where else "")+" ORDER BY timestamp DESC,id DESC LIMIT 250"
    with db() as con: rows=con.execute(sql,args).fetchall()
    result=[]
    for row in rows:
        item=dict(row)
        try: item["detection_reasons"]=json.loads(item.get("detection_reasons") or "[]")
        except (TypeError, ValueError): item["detection_reasons"]=[]
        result.append(item)
    return jsonify(events=result)

@app.post("/api/events")
@require_auth
def ingest():
    data=request.get_json(silent=True) or {}
    required=("event_type","source_ip","message")
    if any(not str(data.get(k,"")).strip() for k in required):
        return jsonify(error="event_type, source_ip and message are required."),400
    with db() as con:
        historical = [r[0] for r in con.execute("SELECT bytes_out FROM events WHERE bytes_out > 0 ORDER BY timestamp DESC LIMIT 100").fetchall()]
    score,severity,confidence,mitre,recommendation,reasons=analyze_event(data, historical)
    with db() as con:
        cur=con.execute("""INSERT INTO events(timestamp,source,event_type,source_ip,username,asset,message,severity,risk_score,confidence,status,mitre,recommendation,detection_reasons,bytes_out,is_demo)
        VALUES(?,?,?,?,?,?,?,?,?,?, 'open',?,?,?,?,0)""",
        (now(),str(data.get("source","manual"))[:80],str(data["event_type"])[:80],str(data["source_ip"])[:80],
         str(data.get("username","unknown"))[:120],str(data.get("asset","unassigned"))[:120],
         str(data["message"])[:1000],severity,score,confidence,mitre,recommendation,json.dumps(reasons),float(data.get("bytes_out",0) or 0)))
        audit(con,"event_ingested",f"Event #{cur.lastrowid}: {severity} risk {score}")
    return jsonify(event={"id":cur.lastrowid,"risk_score":score,"severity":severity,"confidence":confidence,
                          "mitre":mitre,"recommendation":recommendation,"reasons":reasons}),201

@app.post("/api/threat-hunt")
@require_auth
def threat_hunt():
    data = request.get_json(silent=True) or {}
    query = str(data.get("query", "")).strip()[:300]
    if len(query) < 3:
        return jsonify(error="Enter at least 3 characters describing the threat you want to find."), 400
    q = query.lower()
    # Translate analyst language into practical threat-family search terms.
    aliases = {
      "ransomware": ["ransomware","encrypted files","mass file rename","ransom note","backup deletion"],
      "phishing": ["phishing","credential harvest","malicious attachment","spoofed sender"],
      "login": ["login","authentication","failed","password","credential","mfa"],
      "credential": ["credential","password","brute force","spray","login"],
      "exfiltration": ["exfiltration","outbound","data transfer","bulk download","bytes"],
      "malware": ["malware","trojan","backdoor","rootkit","suspicious binary","webshell"],
      "network": ["network","port scan","reconnaissance","ddos","dns","arp","dhcp"],
      "cloud": ["cloud","iam","bucket","access key","metadata","kubernetes","container"],
      "web": ["sql injection","xss","path traversal","ssrf","xxe","webshell","api abuse"],
      "insider": ["insider","bulk download","off-hours","unusual data access","usb"],
      "privilege": ["privilege escalation","admin elevation","sudo","root access"],
      "lateral": ["lateral movement","psexec","wmic remote","remote service"],
      "persistence": ["persistence","scheduled task","startup item","registry","webshell"],
      "denial": ["denial of service","ddos","syn flood","http flood","amplification"],
      "vulnerability": ["vulnerability","cve-","known exploited","kev","unpatched"],
      "supply chain": ["supply chain","malicious package","dependency confusion","typosquatting"],
      "ssh": ["ssh","brute force","authentication failure"],
      "rdp": ["rdp","remote desktop","login failure"],
      "session": ["session","token replay","cookie","account takeover"],
      "exposed secret": ["secret","api key","private key","hardcoded credential"]
    }
    terms = [q]
    for family, words in aliases.items():
        if family in q or any(word in q for word in words[:2] if len(word) > 4 and word in q):
            terms.extend(words)
    # Generic "show threats" requests default to unresolved high-risk events.
    broad = any(x in q for x in ("threat","attack","incident","suspicious","alert"))
    with db() as con:
        rows = con.execute("SELECT * FROM events ORDER BY timestamp DESC,id DESC LIMIT 500").fetchall()
    found = []
    for row in rows:
        item = dict(row)
        try: reasons = json.loads(item.get("detection_reasons") or "[]")
        except (TypeError, ValueError): reasons = []
        haystack = " ".join([str(item.get(k,"")) for k in ("message","event_type","source","source_ip","username","asset","mitre")] + reasons).lower()
        matched = [term for term in dict.fromkeys(terms) if term in haystack]
        if matched or (broad and item["severity"] in ("critical","high") and item["status"] != "resolved"):
            item["detection_reasons"] = reasons
            item["hunt_matches"] = matched or ["Unresolved high-severity event matched broad threat request"]
            found.append(item)
    found.sort(key=lambda x: (x["status"] == "resolved", -int(x["risk_score"]), x["timestamp"]), reverse=False)
    with db() as con:
        audit(con, "threat_hunt", f"Query: {query}; matches: {len(found)}")
    return jsonify(query=query, count=len(found), events=found[:100],
        explanation="Results are matched against recorded event fields and explainable detection reasons. A zero-result response means no matching event exists in the telemetry currently stored; it does not prove the environment is safe.",
        searched_events=len(rows))

@app.post("/api/events/import")
@require_auth
def import_csv():
    if "file" not in request.files: return jsonify(error="Choose a CSV file."),400
    raw=request.files["file"].read().decode("utf-8-sig",errors="replace")
    reader=csv.DictReader(io.StringIO(raw))
    required={"event_type","source_ip","message"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        return jsonify(error="CSV must include event_type, source_ip and message columns."),400
    inserted=0
    with db() as con:
        for row in reader:
            if inserted>=500: break
            if not row.get("event_type") or not row.get("source_ip") or not row.get("message"): continue
            with db() as history_db:
                historical = [r[0] for r in history_db.execute("SELECT bytes_out FROM events WHERE bytes_out > 0 ORDER BY timestamp DESC LIMIT 100").fetchall()]
            score,sev,conf,mitre,rec,_reasons=analyze_event(row, historical)
            con.execute("""INSERT INTO events(timestamp,source,event_type,source_ip,username,asset,message,severity,risk_score,confidence,status,mitre,recommendation,detection_reasons,bytes_out,is_demo)
            VALUES(?,?,?,?,?,?,?,?,?,?, 'open',?,?,?,?,0)""",
            (now(),row.get("source","csv")[:80],row["event_type"][:80],row["source_ip"][:80],
             row.get("username","unknown")[:120],row.get("asset","unassigned")[:120],row["message"][:1000],
             sev,score,conf,mitre,rec,json.dumps(_reasons),float(row.get("bytes_out",0) or 0)))
            inserted+=1
        audit(con,"csv_import",f"Imported {inserted} events")
    return jsonify(imported=inserted)

@app.patch("/api/events/<int:event_id>")
@require_auth
def update_event(event_id):
    data=request.get_json(silent=True) or {}
    status=data.get("status")
    if status not in ("open","investigating","resolved","false_positive"):
        return jsonify(error="Invalid incident status."),400
    with db() as con:
        cur=con.execute("UPDATE events SET status=? WHERE id=?",(status,event_id))
        if cur.rowcount==0: return jsonify(error="Event not found."),404
        audit(con,"incident_status",f"Event #{event_id} set to {status}")
    return jsonify(ok=True,id=event_id,status=status)

@app.get("/api/reports/export")
@require_auth
def export_csv():
    with db() as con: rows=con.execute("SELECT * FROM events ORDER BY timestamp DESC").fetchall()
    output=io.StringIO(); writer=csv.writer(output)
    writer.writerow(rows[0].keys() if rows else ["id","timestamp","source","event_type","source_ip","username","asset","message","severity","risk_score","confidence","status","mitre","recommendation","is_demo"])
    for row in rows: writer.writerow(list(row))
    from flask import Response
    return Response(output.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=soc-events.csv"})

@app.get("/api/audit")
@require_auth
def audit_events():
    with db() as con:
        rows=con.execute("""SELECT a.action,a.detail,a.created_at,u.email FROM audit_log a
        LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 100""").fetchall()
    return jsonify(audit=[dict(r) for r in rows])

@app.get("/api/intelligence")
@require_auth
def intelligence():
    with db() as con:
        rows=con.execute("SELECT mitre,COUNT(*) count,MAX(risk_score) max_risk FROM events GROUP BY mitre ORDER BY count DESC").fetchall()
        types=con.execute("SELECT event_type,COUNT(*) count FROM events GROUP BY event_type ORDER BY count DESC").fetchall()
    return jsonify(techniques=[dict(r) for r in rows],event_types=[dict(r) for r in types],
        framework="MITRE ATT&CK Enterprise",feed_status="Demo/local telemetry only",
        note="External threat-feed enrichment is not configured. Connect an authorized feed before treating indicators as verified intelligence.")

@app.errorhandler(413)
def too_large(_): return jsonify(error="Upload too large. Maximum request size is 2 MB."),413

init_db()
if __name__ == "__main__":
    app.run(host="0.0.0.0",port=int(os.getenv("PORT", "10000")))
