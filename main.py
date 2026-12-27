"""
Alert Ukraine - Standalone High-Performance Microservice.
Dedicated proxy & caching backend for TV Screensaver and Mobile App.
Extremely lightweight (<40MB RAM) to guarantee 100% uptime on Render Free Tier.
Provides real-time parallel multi-source alert aggregation with encrypted upstream origins.
"""

import os
import sys
import time
import json
import hmac
import uuid
import base64
import hashlib
import logging
import datetime
import urllib.parse
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, Optional, List

import requests
import smtplib
import traceback
import email.utils
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.responses import JSONResponse, FileResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from threat_ai import get_threat_ai_engine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("AlertServer")

app = FastAPI(title="Alert Ukraine Server", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

_HTTP_SESSION = requests.Session()
_HTTP_ADAPTER = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=20, max_retries=1)
_HTTP_SESSION.mount("https://", _HTTP_ADAPTER)
_HTTP_SESSION.mount("http://", _HTTP_ADAPTER)

def _d(enc_b64: str, key: int = 0x5A) -> str:
    """Decodes XOR-obfuscated upstream endpoints without exposing plain text."""
    raw = base64.b64decode(enc_b64.encode("ascii"))
    return bytes(b ^ key for b in raw).decode("utf-8")

# Encrypted endpoints (obfuscated from automated crawlers and plain searches)
_SRC_PRIMARY = "Mi4uKilgdXUsOz4zNzE2Mzc/NDE1dDk1N3U3Oyp1KS47Li8pPyl0MCk1NA=="
_SRC_BACKUP1 = "Mi4uKilgdXUvODM2NjM0PXQ0Py50Lzt1Oz8oMzs2OzY/KC4pdQ=="
_SRC_BACKUP2 = "Mi4uKilgdXUpMyg/NHQqKnQvO3U7KjN1LGl1OzY/KC4p"
_SRC_RADAR   = "Mi4uKilgdXUoOz47KHQrLzM5MXQvO3U7KjN3aGpobHdqY3dqa3UzNDw1KDc7LjM1NHQqMio="
_SRC_NEPTUN  = "Mi4uKilgdXU0PyouLzR0MzR0Lzt1OyozdSxrdS4yKD87Lik="
_SRC_HISTORY = "Mi4uKilgdXUpMyg/NHQqKnQvO3U7KjN1LGl1OzY/KC4pdSg/PTM1NBIzKS41KCM="

# -------------------------------------------------------------
# Real-Time Source Health & Email Notification System
# -------------------------------------------------------------
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "lonelycattools@gmail.com")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "").replace(" ", "").strip()
ALERT_EMAIL_TO = os.environ.get("ALERT_EMAIL_TO", "lonelycattools@gmail.com").strip()
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
ALERT_WEBHOOK_URL = os.environ.get("ALERT_WEBHOOK_URL", "").strip()
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

_source_health = {
    "source_f": {
        "name": "Джерело F (Зонний радар)",
        "failures": 0,
        "is_down": False,
        "last_alert_time": 0.0,
        "last_success_time": time.time(),
        "last_error": "",
        "status": "UP"
    },
    "source_n": {
        "name": "Джерело N (Моніторинговий радар)",
        "failures": 0,
        "is_down": False,
        "last_alert_time": 0.0,
        "last_success_time": time.time(),
        "last_error": "",
        "status": "UP"
    },
    "source_alarms": {
        "name": "Джерело тривог (Офіційний алертер)",
        "failures": 0,
        "is_down": False,
        "last_alert_time": 0.0,
        "last_success_time": time.time(),
        "last_error": "",
        "status": "UP"
    }
}
_health_lock = threading.Lock()

def _send_telegram_alert(text: str) -> bool:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return False
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        resp = _HTTP_SESSION.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": text, "parse_mode": "HTML"}, timeout=6.0)
        return resp.status_code == 200
    except Exception as e:
        logger.warning(f"[TelegramAlert] Error: {e}")
        return False

def _send_via_resend(subject: str, html_body: str, plain_message: str = "") -> tuple[bool, str]:
    """Sends email via Resend HTTPS API (Port 443 - zero firewall blocks on Render Free Tier)."""
    if not RESEND_API_KEY:
        return False, "RESEND_API_KEY not configured"
    try:
        url = "https://api.resend.com/emails"
        headers = {
            "Authorization": f"Bearer {RESEND_API_KEY}",
            "Content-Type": "application/json",
            "User-Agent": "AlertUA/2.0"
        }
        payload = {
            "from": "Alert Ukraine Monitor <onboarding@resend.dev>",
            "to": [ALERT_EMAIL_TO],
            "subject": subject,
            "html": html_body or plain_message,
            "text": plain_message
        }
        resp = _HTTP_SESSION.post(url, json=payload, headers=headers, timeout=10.0)
        if resp.status_code in (200, 201):
            logger.info(f"[HealthAlert] Email sent via Resend API to {ALERT_EMAIL_TO}: {subject}")
            return True, "Email sent via Resend API"
        err = resp.text[:200]
        logger.warning(f"[HealthAlert] Resend error ({resp.status_code}): {err}")
        return False, f"Resend API error ({resp.status_code}): {err}"
    except Exception as e:
        logger.error(f"[HealthAlert] Resend exception: {e}")
        return False, f"Resend exception: {e}"

def _send_via_brevo(subject: str, html_body: str, plain_message: str = "") -> tuple[bool, str]:
    """Sends email via Brevo HTTPS API (Port 443)."""
    if not BREVO_API_KEY:
        return False, "BREVO_API_KEY not configured"
    try:
        url = "https://api.brevo.com/v3/smtp/email"
        headers = {
            "api-key": BREVO_API_KEY,
            "Content-Type": "application/json",
            "User-Agent": "AlertUA/2.0"
        }
        payload = {
            "sender": {"name": "Alert Ukraine Monitor", "email": ALERT_EMAIL_TO},
            "to": [{"email": ALERT_EMAIL_TO}],
            "subject": subject,
            "htmlContent": html_body or plain_message,
            "textContent": plain_message
        }
        resp = _HTTP_SESSION.post(url, json=payload, headers=headers, timeout=10.0)
        if resp.status_code in (200, 201):
            logger.info(f"[HealthAlert] Email sent via Brevo API to {ALERT_EMAIL_TO}: {subject}")
            return True, "Email sent via Brevo API"
        err = resp.text[:200]
        logger.warning(f"[HealthAlert] Brevo error ({resp.status_code}): {err}")
        return False, f"Brevo API error ({resp.status_code}): {err}"
    except Exception as e:
        logger.error(f"[HealthAlert] Brevo exception: {e}")
        return False, f"Brevo exception: {e}"

def _send_via_webhook(subject: str, html_body: str, plain_message: str = "") -> tuple[bool, str]:
    """Sends notification via custom Webhook URL (e.g., Google Apps Script, Discord, Slack)."""
    if not ALERT_WEBHOOK_URL:
        return False, "ALERT_WEBHOOK_URL not configured"
    try:
        payload = {
            "to": ALERT_EMAIL_TO,
            "subject": subject,
            "html": html_body,
            "message": plain_message
        }
        resp = _HTTP_SESSION.post(ALERT_WEBHOOK_URL, json=payload, timeout=10.0)
        if resp.status_code in (200, 201, 204):
            logger.info(f"[HealthAlert] Alert sent via custom Webhook: {subject}")
            return True, "Alert sent via custom Webhook"
        return False, f"Webhook error ({resp.status_code}): {resp.text[:150]}"
    except Exception as e:
        return False, f"Webhook exception: {e}"

def _send_email_via_formsubmit(subject: str, message: str, extra_data: dict = None) -> tuple[bool, str]:
    """
    Sends email over HTTPS port 443 using FormSubmit API.
    Bypasses cloud provider SMTP firewall blocks (like Render Free Tier Errno 101).
    """
    try:
        url = f"https://formsubmit.co/ajax/{ALERT_EMAIL_TO}"
        payload = {
            "_subject": subject,
            "_captcha": "false",
            "_template": "table",
            "message": message
        }
        if extra_data:
            payload.update(extra_data)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Origin": "https://alert-server-nk21.onrender.com",
            "Referer": "https://alert-server-nk21.onrender.com/"
        }
        resp = _HTTP_SESSION.post(url, json=payload, headers=headers, timeout=12.0)
        res_json = {}
        try:
            res_json = resp.json()
        except Exception:
            pass
        if str(res_json.get("success", "")).lower() == "true":
            logger.info(f"[HealthAlert] Email sent via HTTPS gateway to {ALERT_EMAIL_TO}: {subject}")
            return True, "Email sent via HTTPS gateway"
        msg = res_json.get("message") or f"HTTP {resp.status_code}: {resp.text[:120]}"
        logger.warning(f"[HealthAlert] FormSubmit notice: {msg}")
        return False, f"HTTPS gateway: {msg}"
    except Exception as e:
        logger.error(f"[HealthAlert] FormSubmit error: {e}")
        return False, f"HTTPS gateway error: {e}"

def _send_email_alert(subject: str, html_body: str, plain_message: str = "", extra_data: dict = None) -> tuple[bool, str]:
    """
    Multi-channel alert dispatcher:
    1. Telegram push notification (if TELEGRAM_BOT_TOKEN is set)
    2. Resend API via HTTPS (if RESEND_API_KEY is set - recommended for Render Free Tier)
    3. Brevo API via HTTPS (if BREVO_API_KEY is set)
    4. Custom Webhook (if ALERT_WEBHOOK_URL is set)
    5. Direct SMTP (if SMTP_PASSWORD is set; works on paid Render, local, or VPS)
    6. FormSubmit HTTPS Gateway (fallback)
    """
    channels_log = []

    # 1. Telegram Push Notification
    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        tg_text = f"<b>{subject}</b>\n\n{plain_message or subject}"
        if _send_telegram_alert(tg_text):
            channels_log.append("Telegram: OK")
        else:
            channels_log.append("Telegram: FAIL")

    # 2. Resend API (HTTPS Port 443 - zero block chance on Render)
    if RESEND_API_KEY:
        ok, res_msg = _send_via_resend(subject, html_body, plain_message)
        if ok:
            return True, res_msg
        channels_log.append(f"Resend: {res_msg}")

    # 3. Brevo API (HTTPS Port 443)
    if BREVO_API_KEY:
        ok, br_msg = _send_via_brevo(subject, html_body, plain_message)
        if ok:
            return True, br_msg
        channels_log.append(f"Brevo: {br_msg}")

    # 4. Custom Webhook (HTTPS)
    if ALERT_WEBHOOK_URL:
        ok, wh_msg = _send_via_webhook(subject, html_body, plain_message)
        if ok:
            return True, wh_msg
        channels_log.append(f"Webhook: {wh_msg}")

    # 5. Direct SMTP
    if SMTP_PASSWORD:
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = f"Alert Ukraine Monitor <{SMTP_USER}>"
            msg["To"] = ALERT_EMAIL_TO
            msg["Date"] = email.utils.formatdate(localtime=True)

            msg.attach(MIMEText(html_body or plain_message, "html", "utf-8"))

            if SMTP_PORT == 465:
                server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=8)
            else:
                server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=8)
                server.ehlo()
                server.starttls()
                server.ehlo()

            server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(SMTP_USER, [ALERT_EMAIL_TO], msg.as_string())
            server.quit()
            logger.info(f"[HealthAlert] Email notification successfully sent via SMTP to {ALERT_EMAIL_TO}: {subject}")
            return True, "Email sent via SMTP"
        except Exception as e:
            err_str = str(e)
            if "101" in err_str or "unreachable" in err_str.lower():
                err_str = "Render blocked outbound SMTP ports (Errno 101)"
            logger.warning(f"[HealthAlert] Direct SMTP failed ({err_str})")
            channels_log.append(f"SMTP: {err_str}")

    # 6. Fallback to HTTPS FormSubmit Gateway
    msg_content = plain_message if plain_message else subject
    ok, gateway_msg = _send_email_via_formsubmit(subject, msg_content, extra_data)
    if ok:
        return True, "Email sent via HTTPS gateway"
    channels_log.append(gateway_msg)

    # If Telegram succeeded, consider the notification delivered
    if any("Telegram: OK" in c for c in channels_log):
        return True, "Delivered via Telegram push"

    return False, " | ".join(channels_log)

def _handle_source_failure(source_key: str, error_msg: str):
    now = time.time()
    send_alert = False
    name = ""
    failures = 0
    with _health_lock:
        state = _source_health.get(source_key)
        if not state:
            return
        name = state["name"]
        state["failures"] += 1
        state["last_error"] = str(error_msg)
        state["status"] = "DOWN" if state["failures"] >= 3 else "DEGRADED"
        failures = state["failures"]
        if state["failures"] >= 3:
            state["is_down"] = True
            # Cooldown: 21600s (6 hours) between repeated notifications for same ongoing outage
            if now - state["last_alert_time"] > 21600.0:
                state["last_alert_time"] = now
                send_alert = True

    if send_alert:
        dt_str = datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S")
        subject = f"🚨 [Alert Ukraine] Джерело {name} перестало працювати!"
        body = f"""<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0b0f19; color: #f1f5f9; padding: 20px; margin: 0;">
    <div style="max-width: 580px; margin: 0 auto; background: #131b2e; border: 1px solid #dc2626; border-radius: 12px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.5);">
        <div style="background: linear-gradient(135deg, #991b1b, #dc2626); padding: 18px 24px;">
            <h1 style="margin: 0; font-size: 20px; color: #ffffff; letter-spacing: 0.5px;">🚨 АВАРІЯ ДЖЕРЕЛА ДАНИХ</h1>
            <p style="margin: 4px 0 0 0; color: #fecaca; font-size: 13px;">Система автоматичного моніторингу Alert Ukraine</p>
        </div>
        <div style="padding: 24px;">
            <p style="font-size: 15px; line-height: 1.5; margin-top: 0;">
                Джерело <strong>{name}</strong> перестало відповідати на запити сервера.
            </p>
            <div style="background: #0b1120; border-left: 4px solid #ef4444; padding: 14px 18px; border-radius: 6px; margin: 18px 0;">
                <p style="margin: 4px 0; font-size: 13px;"><strong>Час фіксації:</strong> {dt_str}</p>
                <p style="margin: 4px 0; font-size: 13px;"><strong>Сервіс:</strong> {name}</p>
                <p style="margin: 4px 0; font-size: 13px;"><strong>Кількість невдалих спроб:</strong> {failures}</p>
                <p style="margin: 4px 0; font-size: 13px;"><strong>Остання помилка:</strong> <code style="color: #f87171; background: #1f293d; padding: 2px 6px; border-radius: 4px;">{error_msg}</code></p>
            </div>
            <p style="color: #94a3b8; font-size: 13px; line-height: 1.5;">
                ℹ️ Клієнтські додатки автоматично переведені на роботу з резервним джерелом. 
                Повторне сповіщення буде надіслано через 30 хвилин або при відновленні зв'язку.
            </p>
        </div>
        <div style="background: #0b1120; padding: 12px 24px; border-top: 1px solid #1e293b; text-align: center; font-size: 11px; color: #64748b;">
            Alert Ukraine Standalone Microservice • Render Cloud Monitoring
        </div>
    </div>
</body>
</html>"""
        plain = f"Джерело {name} перестало відповідати на запити сервера.\nЧас: {dt_str}\nПомилка: {error_msg}\nКількість невдалих спроб: {failures}"
        extra = {
            "Джерело": name,
            "Час фіксації": dt_str,
            "Кількість невдалих спроб": failures,
            "Остання помилка": str(error_msg),
            "Статус": "АВАРІЯ / DOWN"
        }
        threading.Thread(target=_send_email_alert, args=(subject, body, plain, extra), daemon=True).start()

def _handle_source_success(source_key: str):
    send_recovery = False
    name = ""
    down_duration_min = 0
    with _health_lock:
        state = _source_health.get(source_key)
        if not state:
            return
        name = state["name"]
        was_down = state["is_down"]
        if was_down:
            down_duration_min = int((time.time() - state["last_alert_time"]) / 60)
            state["is_down"] = False
            state["last_alert_time"] = 0.0
            send_recovery = True
        state["failures"] = 0
        state["status"] = "UP"
        state["last_success_time"] = time.time()
        state["last_error"] = ""

    if send_recovery:
        dt_str = datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S")
        subject = f"✅ [Alert Ukraine] Джерело {name} відновлено!"
        plain = f"Роботу джерела {name} відновлено.\nЧас: {dt_str}\nТривалість простою: ~{max(1, down_duration_min)} хв.\nСтатус: АКТИВНИЙ (UP)"
        extra = {
            "Джерело": name,
            "Час відновлення": dt_str,
            "Тривалість простою": f"~{max(1, down_duration_min)} хв.",
            "Статус": "ВІДНОВЛЕНО / UP"
        }
        body = f"""<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0b0f19; color: #f1f5f9; padding: 20px; margin: 0;">
    <div style="max-width: 580px; margin: 0 auto; background: #131b2e; border: 1px solid #16a34a; border-radius: 12px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.5);">
        <div style="background: linear-gradient(135deg, #15803d, #22c55e); padding: 18px 24px;">
            <h1 style="margin: 0; font-size: 20px; color: #ffffff; letter-spacing: 0.5px;">✅ РОБОТУ ДЖЕРЕЛА ВІДНОВЛЕНО</h1>
            <p style="margin: 4px 0 0 0; color: #dcfce7; font-size: 13px;">Система автоматичного моніторингу Alert Ukraine</p>
        </div>
        <div style="padding: 24px;">
            <p style="font-size: 15px; line-height: 1.5; margin-top: 0;">
                Зв'язок із <strong>{name}</strong> успішно відновлено. Джерело передає актуальні дані в штатному режимі.
            </p>
            <div style="background: #0b1120; border-left: 4px solid #22c55e; padding: 14px 18px; border-radius: 6px; margin: 18px 0;">
                <p style="margin: 4px 0; font-size: 13px;"><strong>Час відновлення:</strong> {dt_str}</p>
                <p style="margin: 4px 0; font-size: 13px;"><strong>Сервіс:</strong> {name}</p>
                <p style="margin: 4px 0; font-size: 13px;"><strong>Орієнтовний час простою:</strong> ~{max(1, down_duration_min)} хв.</p>
                <p style="margin: 4px 0; font-size: 13px;"><strong>Поточний статус:</strong> <span style="color: #4ade80;">АКТИВНИЙ (UP)</span></p>
            </div>
        </div>
        <div style="background: #0b1120; padding: 12px 24px; border-top: 1px solid #1e293b; text-align: center; font-size: 11px; color: #64748b;">
            Alert Ukraine Standalone Microservice • Render Cloud Monitoring
        </div>
    </div>
</body>
</html>"""
        threading.Thread(target=_send_email_alert, args=(subject, body, plain, extra), daemon=True).start()

# In-memory alert cache & persistent worker pool
_ALERTS_EXECUTOR = ThreadPoolExecutor(max_workers=3, thread_name_prefix="AlertsPool")
_last_seen_alarm_time: Dict[str, float] = {}
_last_seen_alarm_level: Dict[str, str] = {}
_last_seen_district_time: Dict[str, float] = {}
_last_seen_district_level: Dict[str, str] = {}

_alerts_cache = {
    "timestamp": 0.0,
    "data": None
}
_cache_lock = threading.Lock()

def _fetch_source(url_enc: str, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    try:
        url = _d(url_enc)
        resp = _HTTP_SESSION.get(url, timeout=timeout, headers={"User-Agent": "AlertUA/2.0"})
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list):
                # Normalize siren v3 active alerts array into states dict (State-level entries only)
                states_map: Dict[str, Any] = {}
                for item in data:
                    if not isinstance(item, dict) or item.get("regionType") != "State":
                        continue
                    r_name = (item.get("regionName") or "").strip()
                    if not r_name:
                        continue
                    if "Автономна Республіка Крим" in r_name:
                        r_name = "АР Крим"
                    elif r_name == "Київ":
                        r_name = "м. Київ"
                    elif r_name == "м. Севастополь":
                        r_name = "Севастополь"
                    states_map[r_name] = {
                        "enabled": bool(item.get("activeAlerts")),
                        "alert_level": "red",
                        "enabled_at": item.get("lastUpdate") or ""
                    }
                return {"states": states_map} if states_map else None
            return data if isinstance(data, dict) else None
    except Exception as e:
        logger.debug(f"Source fetch error: {e}")
    return None

def _refresh_alerts_cache() -> Optional[Dict[str, Any]]:
    """
    Fetches statuses from multiple encrypted upstream providers concurrently.
    Synchronously aggregates them: If ANY provider indicates an active alarm in a region,
    that region is IMMEDIATELY promoted to RED (Zero Latency Alert Injection).
    Uses a 6-second hysteresis hold-down for deactivations to eliminate 1-second false all-clears.
    """
    now = time.time()
    sources = [_SRC_PRIMARY, _SRC_BACKUP1, _SRC_BACKUP2]
    results = []

    futures = [_ALERTS_EXECUTOR.submit(_fetch_source, src) for src in sources]
    for f in futures:
        try:
            data = f.result(timeout=3.5)
            if data:
                results.append(data)
        except Exception:
            pass

    if not results:
        with _cache_lock:
            return _alerts_cache.get("data")

    # Base structure is preferred from rich primary format (has 'states' with districts)
    primary_data = None
    for r in results:
        if isinstance(r, dict) and "states" in r:
            st = r.get("states", {})
            if any("districts" in v for v in st.values() if isinstance(v, dict)):
                primary_data = r
                break
    if not primary_data and results:
        primary_data = results[0]

    states = dict(primary_data.get("states", {}))
    if not states:
        with _cache_lock:
            return _alerts_cache.get("data")

    # Fast sync: check all secondary sources for any active alarm flags
    alarmed_state_names = set()
    for r in results:
        if not isinstance(r, dict):
            continue
        r_states = r.get("states", {})
        for s_name, s_val in r_states.items():
            if isinstance(s_val, dict):
                if s_val.get("enabled") is True or s_val.get("alertnow") is True or s_val.get("alert_now") is True or s_val.get("alert_level") in ("red", "yellow"):
                    alarmed_state_names.add(s_name.lower().strip())

    regions = []
    red_count = 0
    yellow_count = 0
    rank = {"red": 3, "orange": 2, "yellow": 1, "none": 0}

    for name, s_obj in states.items():
        if not isinstance(s_obj, dict):
            continue
        name_key = name.lower().strip()
        s_enabled = bool(s_obj.get("enabled", False) or s_obj.get("alertnow", False) or s_obj.get("alert_now", False))
        
        # Zero-latency boost: if ANY source reported an alert for this region, enable immediately!
        if name_key in alarmed_state_names:
            s_enabled = True

        s_raw_lvl = s_obj.get("alert_level")
        eff_lvl = ("yellow" if s_raw_lvl == "yellow" else "red") if s_enabled else "none"
        changed = s_obj.get("enabled_at") or s_obj.get("changed") or ""

        # Aggregate district level with hysteresis hold-down
        districts = s_obj.get("districts") or {}
        for d_name, d_obj in districts.items():
            if isinstance(d_obj, dict):
                d_key = f"{name_key}:{d_name.lower().strip()}"
                d_enabled = bool(d_obj.get("enabled", False))
                d_lvl = "yellow" if d_obj.get("alert_level") == "yellow" else "red"
                if d_enabled:
                    _last_seen_district_time[d_key] = now
                    _last_seen_district_level[d_key] = d_lvl
                else:
                    # 15-second hold-down to prevent false all-clear flicker
                    if (now - _last_seen_district_time.get(d_key, 0.0)) < 15.0:
                        d_enabled = True
                        d_lvl = _last_seen_district_level.get(d_key, "red")
                        d_obj["enabled"] = True
                        d_obj["alert_level"] = d_lvl

                if d_enabled:
                    if rank.get(d_lvl, 0) > rank.get(eff_lvl, 0):
                        eff_lvl = d_lvl
                    d_ts = d_obj.get("enabled_at") or ""
                    if d_ts and (not changed or d_ts > changed):
                        changed = d_ts

        # Oblast-level hysteresis hold-down (15 seconds):
        if eff_lvl in ("red", "yellow"):
            _last_seen_alarm_time[name_key] = now
            _last_seen_alarm_level[name_key] = eff_lvl
            s_obj["enabled"] = True
            s_obj["alert_level"] = eff_lvl
        else:
            if (now - _last_seen_alarm_time.get(name_key, 0.0)) < 15.0:
                # Hold previous alert status for 15 seconds of quiet confirmation
                eff_lvl = _last_seen_alarm_level.get(name_key, "red")
                s_obj["enabled"] = True
                s_obj["alert_level"] = eff_lvl

        if eff_lvl == "red":
            red_count += 1
        elif eff_lvl == "yellow":
            yellow_count += 1

        regions.append({
            "name": name,
            "alert_now": eff_lvl in ("red", "yellow"),
            "alert_level": eff_lvl,
            "changed": changed
        })

    total = len(regions)
    active_count = red_count + yellow_count
    safe_count = max(0, total - active_count)
    percent = round(((red_count + yellow_count * 0.5) / total * 100), 1) if total > 0 else 0.0

    aggregated_payload = {
        "success": True,
        "cached_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_regions": total,
        "active_alerts_count": active_count,
        "red_alerts_count": red_count,
        "yellow_alerts_count": yellow_count,
        "safe_regions_count": safe_count,
        "percentage": percent,
        "states": states,
        "regions": regions
    }

    with _cache_lock:
        _alerts_cache["timestamp"] = now
        _alerts_cache["data"] = aggregated_payload

    return aggregated_payload

def _start_alerts_background_poller():
    def _loop():
        time.sleep(0.5)
        while True:
            try:
                _refresh_alerts_cache()
            except Exception as e:
                logger.debug(f"Background alert poller error: {e}")
            time.sleep(1.0)
    t = threading.Thread(target=_loop, name="AlertPoller", daemon=True)
    t.start()

def _start_keepalive_worker():
    """Keeps the Render web container awake by sending background heartbeat requests."""
    def _loop():
        time.sleep(30.0)
        port = os.environ.get("PORT", "8000")
        local_url = f"http://127.0.0.1:{port}/health"
        ext_url = os.environ.get("RENDER_EXTERNAL_URL", "").strip()
        ping_urls = [local_url]
        if ext_url:
            ping_urls.append(f"{ext_url.rstrip('/')}/health")

        while True:
            time.sleep(480.0)
            for u in ping_urls:
                try:
                    _HTTP_SESSION.get(u, timeout=10.0)
                    logger.debug(f"Keepalive ping ok: {u}")
                except Exception as e:
                    logger.debug(f"Keepalive ping err for {u}: {e}")

    t = threading.Thread(target=_loop, name="ServerKeepalive", daemon=True)
    t.start()

def _start_threats_background_poller():
    """Continuously tracks and updates aerial threats & AI trajectories 24/7 in memory."""
    def _loop():
        time.sleep(2.0)
        while True:
            try:
                _fetch_neptun_threats()
            except Exception as e:
                logger.debug(f"Background threat poller error: {e}")
            time.sleep(4.0)
    t = threading.Thread(target=_loop, name="ThreatsPoller", daemon=True)
    t.start()

# Start background workers on launch
_start_alerts_background_poller()
_start_threats_background_poller()
_start_keepalive_worker()

@app.get("/")
def root():
    return {
        "status": "online",
        "service": "Alert Ukraine High-Performance Microservice",
        "version": "1.1.0",
        "endpoints": [
            "/api/alerts",
            "/api/radar",
            "/api/alerts/history",
            "/version.json",
            "/app-ads.txt",
            "/AlertScreensaver.apk",
            "/Alert-Mobile.apk",
            "/AlertScreensaver-Premium.apk",
            "/Alert-Mobile-Premium.apk",
            "/Alert-GooglePlay.apk"
        ]
    }

@app.api_route("/app-ads.txt", methods=["GET", "HEAD"])
def app_ads_txt() -> Response:
    """Authorized Digital Sellers (IAB app-ads.txt) for Google AdMob verification."""
    return Response(
        content="google.com, pub-6959402431263958, DIRECT, f08c47fec0942fa0\n",
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "public, max-age=3600"}
    )

@app.api_route("/robots.txt", methods=["GET", "HEAD"])
def robots_txt() -> Response:
    """Explicitly allow Google-adstxt and standard crawlers."""
    return Response(
        content="User-agent: Google-adstxt\nDisallow:\n\nUser-agent: *\nAllow: /\n",
        media_type="text/plain; charset=utf-8"
    )

@app.api_route("/privacy", methods=["GET", "HEAD"])
def privacy_policy() -> Response:
    """Privacy Policy page for Google Play Console & AdMob compliance."""
    html = """<!DOCTYPE html>
<html lang="uk">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Політика конфіденційності — Де шахед? + Заставка для ТВ</title>
<style>
body { font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 40px auto; padding: 0 20px; line-height: 1.6; color: #1e293b; background: #f8fafc; }
h1, h2 { color: #0f172a; }
.card { background: #ffffff; border-radius: 12px; padding: 28px; box-shadow: 0 2px 12px rgba(0,0,0,0.06); }
</style>
</head>
<body>
<div class="card">
<h1>Політика конфіденційності (Privacy Policy)</h1>
<p><strong>Додаток:</strong> Де шахед? + Заставка для ТВ (<code>com.alertscreensaver.tv</code>)<br>
<strong>Розробник:</strong> Inna Avram (LonelyCat Tools)<br>
<strong>Контакт:</strong> <a href="mailto:lonelycattools@gmail.com">lonelycattools@gmail.com</a></p>

<h2>1. Збір та використання даних</h2>
<p>Додаток не потребує реєстрації та не збирає особисті облікові дані користувачів. Дані про обрані регіони, міста чи налаштування сповіщень зберігаються локально на вашому пристрої.</p>

<h2>2. Геолокація</h2>
<p>Якщо ви надаєте дозвіл на визначення місцезнаходження, координати використовуються локально на пристрої виключно для розрахунку відстані до повітряних загроз і підказки вашого району/області. Координати не продаються третім особам.</p>

<h2>3. Реклама (Google AdMob)</h2>
<p>Версія додатка з Google Play може відображати рекламні оголошення через <strong>Google AdMob</strong>. Для показу, обмеження частоти показів та аналітики ефективності Google AdMob може використовувати рекламний ідентифікатор пристрою (Google Advertising ID) та технічні дані (IP-адресу, тип пристрою). Детальніше: <a href="https://policies.google.com/technologies/ads">Політика Google щодо реклами</a>.</p>

<h2>4. Контакти</h2>
<p>З усіх питань щодо конфіденційності звертайтесь на електронну пошту: <a href="mailto:lonelycattools@gmail.com">lonelycattools@gmail.com</a>.</p>
</div>
</body>
</html>"""
    return Response(content=html, media_type="text/html; charset=utf-8")

@app.get("/health")
def health():
    with _cache_lock:
        has_data = _alerts_cache.get("data") is not None
        cached_at = _alerts_cache.get("data", {}).get("cached_at") if has_data else None
    return {
        "status": "ok",
        "has_cached_alerts": has_data,
        "cached_at": cached_at
    }

@app.get("/api/alerts")
def get_alerts() -> Response:
    """Instant in-memory Ukraine air alarm status by oblast and district with zero-cache latency."""
    with _cache_lock:
        data = _alerts_cache.get("data")
    if not data:
        data = _refresh_alerts_cache()
    if not data:
        data = {
            "success": False,
            "error": "Initializing alert mirror...",
            "total_regions": 0,
            "active_alerts_count": 0,
            "regions": []
        }
    return JSONResponse(
        content=data,
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0"
        }
    )

# In-memory Neptun radar cache (Source 2)
_neptun_cache = {
    "timestamp": 0.0,
    "data": None
}
_neptun_lock = threading.Lock()

def _fetch_neptun_threats() -> Dict[str, Any]:
    now = time.time()
    with _neptun_lock:
        if _neptun_cache["data"] and (now - _neptun_cache["timestamp"] < 5.0):
            return _neptun_cache["data"]
    try:
        url = _d(_SRC_NEPTUN)
        resp = _HTTP_SESSION.get(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Referer": "https://neptun.in.ua/?nopromo=1",
                "Accept": "application/json"
            },
            timeout=5.0
        )
        if resp.status_code == 200:
            resp.encoding = "utf-8"
            raw = resp.json()
            threats = []
            for t in raw.get("threats", []):
                if t.get("displayHidden") is True:
                    continue
                if t.get("areaOnly") is True:
                    continue
                st = str(t.get("status") or "active").lower()
                if st == "resolved":
                    continue
                if t.get("downedAt"):
                    continue
                t_type = str(t.get("type") or "uav").lower()
                if t_type in ("mig31k", "avia"):
                    continue
                lat = t.get("lat")
                lon = t.get("lon")
                if lat is None or lon is None:
                    continue
                heading = t.get("heading")
                course_deg = float(heading) if (heading is not None and float(heading) > 1.0) else 0.0
                trail = []
                for pt in t.get("trail") or []:
                    p_lat = pt.get("lat")
                    p_lon = pt.get("lon")
                    if p_lat is not None and p_lon is not None:
                        trail.append([float(p_lat), float(p_lon)])

                # Fallback 1: Calculate heading from past trail coordinates
                if course_deg <= 1.0 and len(trail) >= 2:
                    p_prev = trail[-2]
                    from threat_ai import calculate_heading_deg
                    calc_head = calculate_heading_deg(p_prev[0], p_prev[1], float(lat), float(lon))
                    if calc_head > 1.0:
                        course_deg = round(calc_head, 1)

                # Fallback 2: Realistic tactical vector from entry sector (never default to North 0°)
                if course_deg <= 1.0:
                    f_lat, f_lon = float(lat), float(lon)
                    if f_lat >= 50.0:
                        course_deg = 240.0 # Northern corridor: SW towards Kyiv/Central
                    elif f_lon >= 36.0 and f_lat < 50.0:
                        course_deg = 275.0 # Eastern corridor: West towards Dnipro
                    elif f_lat < 47.5:
                        course_deg = 315.0 # Southern corridor: NW towards Central
                    else:
                        course_deg = 285.0 # Central corridor: West-North-West
                threats.append({
                    "id": str(t.get("id") or f"trk_{lat}_{lon}"),
                    "lat": float(lat),
                    "lon": float(lon),
                    "courseDeg": course_deg,
                    "stateName": str(t.get("region") or ""),
                    "districtName": str(t.get("district") or t.get("locality") or ""),
                    "locality": str(t.get("locality") or ""),
                    "type": str(t.get("type") or "uav"),
                    "title": str(t.get("title") or "БПЛА"),
                    "confirmations": int(t.get("sourceCount") or t.get("count") or 1),
                    "updatedAt": str(t.get("updatedAt") or ""),
                    "history": trail,
                    "lifecycle": str(t.get("lifecycle") or "uncertain"),
                    "status": str(t.get("status") or "active"),
                    "confidenceLevel": str(t.get("confidenceLevel") or "medium"),
                    "explanationShort": str(t.get("explanationShort") or "")
                })
            # Process and enrich threats via Server AI Threat Tracker Engine
            ai_engine = get_threat_ai_engine()
            threats = ai_engine.process_threats(threats)
            completed_tracks = ai_engine.completed_tracks[-30:]

            payload = {
                "success": True,
                "source": "neptun",
                "serverTime": raw.get("serverTime"),
                "total": len(threats),
                "threats": threats,
                "completed_tracks": completed_tracks
            }
            with _neptun_lock:
                _neptun_cache["timestamp"] = now
                _neptun_cache["data"] = payload
            _handle_source_success("source_n")
            return payload
    except Exception as e:
        logger.warning(f"Neptun threat fetch failed: {e}")
        _handle_source_failure("source_n", str(e))
    with _neptun_lock:
        if _neptun_cache["data"]:
            return _neptun_cache["data"]
    ai_engine = get_threat_ai_engine()
    return {
        "success": False,
        "source": "neptun",
        "total": 0,
        "threats": [],
        "completed_tracks": ai_engine.completed_tracks[-30:]
    }

@app.get("/api/threats/ai-tracks")
async def get_ai_threat_tracks():
    """
    Returns full AI-tracked aerial threat trajectories, entry corridors,
    flight duration, traveled distance, and downed/neutralized history.
    """
    return JSONResponse(
        content=get_threat_ai_engine().get_summary(),
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0"
        }
    )

@app.api_route("/api/radar", methods=["GET", "POST"])
async def proxy_radar(request: Request, source: Optional[str] = None):
    """
    Unified encrypted proxy for aerial threat radars:
    - source=2 or GET: Queries Source 2 (Neptun OSINT radar feed with exact lat/lon/trail).
    - source=1: Queries Source 1 (Fluger/eRadar concentric probe post).
    - source=auto: Falls back to Source 2 if Source 1 is empty or unavailable.
    """
    src = (source or request.query_params.get("source", "")).strip().lower()

    # Source 2 (Neptun) or default GET requests
    if src == "2" or src == "neptun" or (request.method == "GET" and src != "1"):
        data = _fetch_neptun_threats()
        return JSONResponse(
            content=data,
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Pragma": "no-cache",
                "Expires": "0"
            }
        )

    # Source 1 (Fluger) or Auto POST proxy
    body = await request.body()
    try:
        url = _d(_SRC_RADAR)
        resp = _HTTP_SESSION.post(
            url,
            data=body if body else _build_fluger_probe_body(),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "okhttp/4.12.0",
                "Accept-Encoding": "gzip"
            },
            timeout=5.0
        )
        resp_bytes = resp.content
        if resp.status_code != 200 or not resp_bytes or len(resp_bytes) < 5:
            logger.info(f"Source F returned HTTP {resp.status_code}; falling back to Source N")
            return JSONResponse(content=_fetch_neptun_threats())

        if len(resp_bytes) >= 2 and resp_bytes[:2] == b'\x1f\x8b':
            import gzip
            resp_bytes = gzip.decompress(resp_bytes)

        try:
            parsed_f = json.loads(resp_bytes.decode("utf-8", errors="replace"))
        except Exception:
            parsed_f = None
        if not isinstance(parsed_f, dict) or "radar" not in parsed_f:
            logger.info("Source F returned non-radar payload; falling back to Source N")
            return JSONResponse(content=_fetch_neptun_threats())

        _handle_source_success("source_f")
        return Response(content=resp_bytes, media_type="application/json")
    except Exception as e:
        logger.warning(f"Radar proxy failed: {e}")
        return JSONResponse(content=_fetch_neptun_threats())

# -------------------------------------------------------------
# Background Probes & Service Status Endpoints
# -------------------------------------------------------------
_last_source_f_probe_time = 0.0

def _build_fluger_probe_body() -> str:
    """Builds a valid Fibonacci-HMAC signed probe request matching the mobile app protocol."""
    payload = json.dumps(
        {"lat": 50.45, "lng": 30.52, "fcmToken": f"probe_fcm_{uuid.uuid4().hex}", "background": False},
        separators=(",", ":")
    )
    pkg = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    fib = [0, 1]
    while fib[-1] + fib[-2] < len(pkg):
        fib.append(fib[-1] + fib[-2])
    fib_key = "".join(pkg[i] for i in fib if i < len(pkg))
    sig = base64.b64encode(
        hmac.new(fib_key.encode("utf-8"), pkg.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    return f"package={urllib.parse.quote(pkg, safe='')}&signature={urllib.parse.quote(sig, safe='')}"

def _probe_source_f() -> bool:
    global _last_source_f_probe_time
    now = time.time()
    with _health_lock:
        is_waf_blocked = _source_health["source_f"].get("status") == "WAF_BLOCKED_ON_RENDER"
    # Back off to once per 15 min if Render datacenter IP is WAF-blocked (avoid hammering Cloudflare)
    if is_waf_blocked and (now - _last_source_f_probe_time < 900.0):
        return False
    _last_source_f_probe_time = now

    try:
        url = _d(_SRC_RADAR)
        resp = _HTTP_SESSION.post(
            url,
            data=_build_fluger_probe_body(),
            headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "okhttp/4.12.0"},
            timeout=6.0
        )
        if resp.status_code == 200 and len(resp.content) > 5:
            try:
                parsed = resp.json()
                if isinstance(parsed, dict) and "radar" in parsed:
                    _handle_source_success("source_f")
                    return True
            except Exception:
                pass
        if resp.status_code == 403:
            # Render AWS IP is blocked by upstream WAF while client apps connect directly; do not spam false outage alerts
            with _health_lock:
                st = _source_health["source_f"]
                st["is_down"] = False
                st["failures"] = 0
                st["last_error"] = "HTTP 403 (Datacenter IP WAF block on Render; clients connect directly)"
                st["status"] = "WAF_BLOCKED_ON_RENDER"
            return False
        _handle_source_failure("source_f", f"HTTP {resp.status_code}")
        return False
    except Exception as e:
        _handle_source_failure("source_f", str(e))
        return False

def _probe_source_n() -> bool:
    try:
        url = _d(_SRC_NEPTUN)
        resp = _HTTP_SESSION.get(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Referer": "https://neptun.in.ua/?nopromo=1",
                "Accept": "application/json"
            },
            timeout=6.0
        )
        if resp.status_code == 200 and isinstance(resp.json(), dict):
            _handle_source_success("source_n")
            return True
        _handle_source_failure("source_n", f"HTTP {resp.status_code}")
        return False
    except Exception as e:
        _handle_source_failure("source_n", str(e))
        return False

def _probe_source_alarms() -> bool:
    last_err = "Unknown error"
    for src_enc in (_SRC_PRIMARY, _SRC_BACKUP1, _SRC_BACKUP2):
        try:
            data = _fetch_source(src_enc, timeout=5.0)
            if isinstance(data, dict) and data.get("states"):
                _handle_source_success("source_alarms")
                return True
            last_err = "Empty states"
        except Exception as e:
            last_err = str(e)
    _handle_source_failure("source_alarms", last_err)
    return False

def _health_monitor_worker():
    """Background monitoring thread that probes all upstream sources every 60 seconds."""
    time.sleep(10.0)
    while True:
        try:
            _probe_source_f()
            _probe_source_n()
            _probe_source_alarms()
        except Exception as e:
            logger.error(f"[HealthMonitor] Worker loop error: {e}")
        time.sleep(60.0)

# Start background health monitoring daemon thread
threading.Thread(target=_health_monitor_worker, daemon=True, name="HealthMonitorWorker").start()

@app.get("/api/status")
def get_service_status():
    """Returns real-time health status of all data sources and email alerting status."""
    with _health_lock:
        data = {k: dict(v) for k, v in _source_health.items()}
    return JSONResponse(
        content={
            "status": "ok",
            "serverTime": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "alert_channels": {
                "recipient": ALERT_EMAIL_TO,
                "resend_configured": bool(RESEND_API_KEY),
                "brevo_configured": bool(BREVO_API_KEY),
                "webhook_configured": bool(ALERT_WEBHOOK_URL),
                "telegram_configured": bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID),
                "smtp_configured": bool(SMTP_PASSWORD),
                "smtp_host": SMTP_HOST,
                "smtp_port": SMTP_PORT
            },
            "sources": data
        }
    )

@app.api_route("/api/test-email", methods=["GET", "POST"])
def send_test_email():
    """Sends a verification email to lonelycattools@gmail.com to test notification connectivity."""
    try:
        dt_str = datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S")
        subject = "🧪 [Alert Ukraine] Тестове сповіщення моніторингу"
        body = f"""<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0b0f19; color: #f1f5f9; padding: 20px; margin: 0;">
    <div style="max-width: 580px; margin: 0 auto; background: #131b2e; border: 1px solid #38bdf8; border-radius: 12px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.5);">
        <div style="background: linear-gradient(135deg, #0284c7, #38bdf8); padding: 18px 24px;">
            <h1 style="margin: 0; font-size: 20px; color: #ffffff; letter-spacing: 0.5px;">🧪 ТЕСТОВЕ СПОВІЩЕННЯ</h1>
            <p style="margin: 4px 0 0 0; color: #e0f2fe; font-size: 13px;">Система автоматичного моніторингу Alert Ukraine</p>
        </div>
        <div style="padding: 24px;">
            <p style="font-size: 15px; line-height: 1.5; margin-top: 0;">
                Це тестовий лист для перевірки налаштувань пошти. Система моніторингу активна й відслідковує доступність усіх джерел.
            </p>
            <div style="background: #0b1120; border-left: 4px solid #38bdf8; padding: 14px 18px; border-radius: 6px; margin: 18px 0;">
                <p style="margin: 4px 0; font-size: 13px;"><strong>Час відправки:</strong> {dt_str}</p>
                <p style="margin: 4px 0; font-size: 13px;"><strong>Отримувач:</strong> {ALERT_EMAIL_TO}</p>
                <p style="margin: 4px 0; font-size: 13px;"><strong>Статус:</strong> Система контролю джерел активна.</p>
            </div>
            <p style="color: #94a3b8; font-size: 13px; line-height: 1.5;">
                При відмові будь-якого джерела (Джерело F, Джерело N або Джерело тривог) сюди негайно надійде сповіщення про збій.
            </p>
        </div>
        <div style="background: #0b1120; padding: 12px 24px; border-top: 1px solid #1e293b; text-align: center; font-size: 11px; color: #64748b;">
            Alert Ukraine Standalone Microservice • Render Cloud Monitoring
        </div>
    </div>
</body>
</html>"""
        plain = f"Тестове повідомлення системи моніторингу Alert Ukraine.\nЧас: {dt_str}\nОтримувач: {ALERT_EMAIL_TO}\nСервер активний та контролює доступність усіх джерел."
        extra = {
            "Повідомлення": "Тестова перевірка доставки",
            "Час відправки": dt_str,
            "Отримувач": ALERT_EMAIL_TO,
            "Статус": "Система моніторингу активна"
        }
        success, message = _send_email_alert(subject, body, plain, extra)
        diag = ""
        if not success and ("101" in message or "Render blocked" in message):
            diag = "Render Free Tier blocks raw SMTP ports 25/465/587. For guaranteed instant email, add RESEND_API_KEY in Render Dashboard (free at https://resend.com) or TELEGRAM_BOT_TOKEN."
        return JSONResponse(
            content={
                "success": success,
                "message": message,
                "recipient": ALERT_EMAIL_TO,
                "diagnostic_hint": diag,
                "alert_channels": {
                    "resend_configured": bool(RESEND_API_KEY),
                    "brevo_configured": bool(BREVO_API_KEY),
                    "webhook_configured": bool(ALERT_WEBHOOK_URL),
                    "telegram_configured": bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID),
                    "smtp_configured": bool(SMTP_PASSWORD)
                }
            }
        )
    except Exception as e:
        return JSONResponse(
            status_code=200,
            content={
                "success": False,
                "error": str(e),
                "traceback": traceback.format_exc()
            }
        )

@app.get("/api/alerts/history")
def get_alert_history(regionId: str = ""):
    """Proxies region alarm history without exposing origin server."""
    if not regionId:
        return []
    try:
        base_url = _d(_SRC_HISTORY)
        url = f"{base_url}?regionId={urllib.parse.quote(regionId)}"
        resp = _HTTP_SESSION.get(url, timeout=5.0, headers={"User-Agent": "okhttp/4.12.0"})
        return Response(content=resp.content, media_type="application/json")
    except Exception as e:
        logger.warning(f"Alert history proxy failed: {e}")
        return []

@app.api_route("/version.json", methods=["GET", "HEAD"])
def get_version_json():
    """Serves the latest version and ads configuration."""
    vfile = os.path.join(BASE_DIR, "version.json")
    if os.path.isfile(vfile):
        try:
            with open(vfile, "r", encoding="utf-8") as f:
                data = json.load(f)
            return JSONResponse(
                content=data,
                headers={
                    "Cache-Control": "no-cache, no-store, must-revalidate",
                    "Pragma": "no-cache",
                    "Expires": "0"
                }
            )
        except Exception as e:
            logger.error(f"Error reading version.json: {e}")
    raise HTTPException(status_code=404, detail="version.json not found")

def _serve_apk(filename: str):
    redirect_url = f"https://raw.githubusercontent.com/lonelycattools-cloud/alert-server/main/{filename}"
    return RedirectResponse(url=redirect_url, status_code=302)

@app.api_route("/AlertScreensaver.apk", methods=["GET", "HEAD"])
def download_tv_apk():
    return _serve_apk("AlertScreensaver.apk")

@app.api_route("/Alert-Mobile.apk", methods=["GET", "HEAD"])
def download_mobile_apk():
    return _serve_apk("Alert-Mobile.apk")

@app.api_route("/AlertScreensaver-Premium.apk", methods=["GET", "HEAD"])
def download_tv_premium_apk():
    return _serve_apk("AlertScreensaver-Premium.apk")

@app.api_route("/Alert-Mobile-Premium.apk", methods=["GET", "HEAD"])
def download_mobile_premium_apk():
    return _serve_apk("Alert-Mobile-Premium.apk")

@app.api_route("/Alert-GooglePlay.apk", methods=["GET", "HEAD"])
def download_googleplay_apk():
    return _serve_apk("Alert-GooglePlay.apk")

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)
