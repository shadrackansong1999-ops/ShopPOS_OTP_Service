"""Sends the installation codes. Choose the transport with MAIL_TRANSPORT:
  smtp     real email (set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM)
  file     writes each email to CLOUD_DATA_DIR/outbox (for testing)
  console  prints it in the server log (for testing)
"""
import json
import os
import smtplib
import ssl
import time
import urllib.request
from email.message import EmailMessage


def send_mail(to: str, subject: str, body: str, data_dir: str) -> bool:
    mode = os.environ.get("MAIL_TRANSPORT", "smtp").lower()
    if mode == "file":
        out = os.path.join(data_dir, "outbox")
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, f"{time.time_ns()}.json"), "w", encoding="utf8") as f:
            json.dump({"to": to, "subject": subject, "body": body}, f)
        return True
    if mode == "console":
        print(f"[MAIL to {to}] {subject}\n{body}")
        return True
    if mode == "brevo":
        req = urllib.request.Request("https://api.brevo.com/v3/smtp/email", method="POST",
            headers={"api-key": os.environ.get("BREVO_API_KEY", ""), "Content-Type": "application/json"},
            data=json.dumps({"sender": {"email": os.environ.get("SMTP_FROM", "")},
                             "to": [{"email": to}], "subject": subject, "textContent": body}).encode())
        try:
            urllib.request.urlopen(req, timeout=20).close()
            return True
        except Exception as e:
            print(f"[MAIL] sending failed: {type(e).__name__}")
            return False
    host = os.environ.get("SMTP_HOST", "")
    if not host:
        print("[MAIL] SMTP_HOST is not set, so the email could not be sent.")
        return False
    msg = EmailMessage()
    msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER", "")
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
        ctx = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=ctx, timeout=20) as s:
                s.login(os.environ.get("SMTP_USER", ""), os.environ.get("SMTP_PASS", ""))
                s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=20) as s:
                s.starttls(context=ctx)
                s.login(os.environ.get("SMTP_USER", ""), os.environ.get("SMTP_PASS", ""))
                s.send_message(msg)
        return True
    except Exception as e:
        print(f"[MAIL] sending failed: {type(e).__name__}")
        return False
