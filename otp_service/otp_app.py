"""ShopPOS installation-code (email OTP) service. Holds no shop data."""
import base64, hashlib, hmac, os, re, secrets, sqlite3, time, uuid
from contextlib import closing, contextmanager

from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from werkzeug.middleware.proxy_fix import ProxyFix
from mailer import send_mail

DATA = os.environ.get("OTP_DATA_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
os.makedirs(DATA, exist_ok=True)
OTP_RECIPIENT = os.environ.get("INSTALL_OTP_RECIPIENT", "shadrackoheneansong@gmail.com").strip()
SECRET = (os.environ.get("OTP_SECRET") or os.environ.get("ACTIVATION_SIGNING_KEY") or secrets.token_hex(32)).encode()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4096
if os.environ.get("BEHIND_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


@contextmanager
def cdb():
    with closing(sqlite3.connect(os.path.join(DATA, "otp.db"), timeout=15)) as c:
        c.row_factory = sqlite3.Row
        with c:
            yield c


with cdb() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS install_otps(
        machine_id TEXT PRIMARY KEY, code_hash TEXT, expires REAL, attempts INTEGER DEFAULT 0,
        sent_at REAL, window_start REAL, sent_in_window INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS installs(
        id INTEGER PRIMARY KEY AUTOINCREMENT, machine_id TEXT, install_id TEXT, channel TEXT, ip TEXT, issued REAL);
    CREATE TABLE IF NOT EXISTS hits(k TEXT, ts REAL);
    """)


def allowed(key, limit, window):
    now = time.time()
    with cdb() as c:
        c.execute("DELETE FROM hits WHERE ts<?", (now - 3600,))
        if c.execute("SELECT COUNT(*) FROM hits WHERE k=? AND ts>?", (key, now - window)).fetchone()[0] >= limit:
            return False
        c.execute("INSERT INTO hits VALUES(?,?)", (key, now))
    return True


def hmac_hex(*parts):
    return hmac.new(SECRET, "|".join(parts).encode(), hashlib.sha256).hexdigest()


def jok(**kw):
    return jsonify(ok=True, **kw)


def jerr(msg, code=400):
    return jsonify(ok=False, error=msg), code


def audit(action, _a=None, _s=None, detail=""):
    print(f"[AUDIT] {action} {detail}", flush=True)


def _signing_key():
    raw = os.environ.get("ACTIVATION_SIGNING_KEY", "").strip()
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw)) if raw else None


@app.route("/health")
def health():
    return jok(service="shoppos-otp", signing_ready=_signing_key() is not None)


_MACHINE_RE = re.compile(r"[0-9a-f]{40}")


@app.route("/v1/install/otp/request", methods=["POST"])
def install_otp_request():
    d = request.get_json(silent=True) or {}
    mid = str(d.get("machine_id", ""))
    ip = request.remote_addr or "?"
    if not _MACHINE_RE.fullmatch(mid):
        return jerr("Invalid request.")
    if not allowed("otp-ip:" + ip, 10, 3600):
        return jerr("Too many requests from this address. Try again later.", 429)
    now = time.time()
    with cdb() as c:
        r = c.execute("SELECT * FROM install_otps WHERE machine_id=?", (mid,)).fetchone()
        if r and now - (r["sent_at"] or 0) < 60:
            return jerr(f"A code was just sent. Wait {int(60 - (now - r['sent_at']))} seconds to ask again.", 429)
        win_start, n = (r["window_start"], r["sent_in_window"]) if r and now - (r["window_start"] or 0) < 3600 else (now, 0)
        if n >= 5:
            return jerr("Too many codes were requested for this computer. Try again in an hour.", 429)
        code = f"{secrets.randbelow(1000000):06d}"
        c.execute("""INSERT OR REPLACE INTO install_otps(machine_id,code_hash,expires,attempts,sent_at,window_start,sent_in_window)
                     VALUES(?,?,?,?,?,?,?)""", (mid, hmac_hex("otp", mid, code), now + 600, 0, now, win_start, n + 1))
    body = (f"ShopPOS installation code: {code}\n\n"
            f"Someone is installing ShopPOS and needs this code to unlock it. It works once and expires in 10 minutes.\n\n"
            f"Computer name : {str(d.get('host', ''))[:60]}\nSystem        : {str(d.get('os', ''))[:60]}\n"
            f"Version       : {str(d.get('app_version', ''))[:20]} ({str(d.get('channel', ''))[:10]})\n"
            f"Request from  : {ip}\nTime (UTC)    : {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}\n\n"
            f"If you did not expect this, ignore this email and do not share the code.\n\nSpider Software")
    if not send_mail(OTP_RECIPIENT, f"ShopPOS installation code {code}", body, DATA):
        return jerr("The code could not be emailed right now. Please try again shortly.", 502)
    audit("OTP_SENT", None, None, mid[-6:])
    return jok()


@app.route("/v1/install/otp/verify", methods=["POST"])
def install_otp_verify():
    d = request.get_json(silent=True) or {}
    mid, code = str(d.get("machine_id", "")), re.sub(r"\D", "", str(d.get("otp", "")))
    ip = request.remote_addr or "?"
    if not _MACHINE_RE.fullmatch(mid) or len(code) != 6:
        return jerr("Invalid code.")
    if not allowed("otpv-ip:" + ip, 20, 3600):
        return jerr("Too many attempts. Try again later.", 429)
    key = _signing_key()
    if key is None:
        return jerr("The cloud service is not set up to sign installations.", 503)
    now = time.time()
    with cdb() as c:
        r = c.execute("SELECT * FROM install_otps WHERE machine_id=?", (mid,)).fetchone()
        if not r or now > r["expires"] or r["attempts"] >= 5:
            c.execute("DELETE FROM install_otps WHERE machine_id=?", (mid,))
            return jerr("That code has expired. Ask for a new one.")
        if not hmac.compare_digest(r["code_hash"], hmac_hex("otp", mid, code)):
            c.execute("UPDATE install_otps SET attempts=attempts+1 WHERE machine_id=?", (mid,))
            return jerr("That code is not correct.")
        c.execute("DELETE FROM install_otps WHERE machine_id=?", (mid,))          # one use only
        install_id = uuid.uuid4().hex
        channel = "packaged" if d.get("channel") == "packaged" else "source"
        issued = int(now)
        c.execute("INSERT INTO installs(machine_id,install_id,channel,ip,issued) VALUES(?,?,?,?,?)",
                  (mid, install_id, channel, ip, issued))
    cert = {"machine_id": mid, "install_id": install_id, "channel": channel, "issued_at": str(issued)}
    cert["sig"] = base64.b64encode(key.sign("|".join([mid, install_id, channel, str(issued)]).encode())).decode()
    audit("INSTALL_UNLOCKED", None, None, mid[-6:])
    return jok(certificate=cert)


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 8081)))
