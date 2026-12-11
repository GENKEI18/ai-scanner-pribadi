import socket as _sock
_orig_gai = _sock.getaddrinfo
_DNS_CACHE = {}
def _fast_gai(host, port, *a, **kw):
    if host in _DNS_CACHE:
        return _orig_gai(_DNS_CACHE[host], port, *a, **kw)
    try:
        res = _orig_gai(host, port, *a, **kw)
        if res:
            _DNS_CACHE[host] = res[0][4][0]
        return res
    except Exception:
        if "googleapis" in str(host):
            return _orig_gai("142.250.199.10", port, *a, **kw)
        raise
_sock.getaddrinfo = _fast_gai

import os as _os
if _os.path.exists("/app/.env"):
    for _line in open("/app/.env", encoding="utf-8"):
        if _line.strip().startswith("GEMINI_API_KEY="):
            _os.environ["GEMINI_API_KEY"] = _line.strip().split("=", 1)[1].strip('"').strip("'")

import copy
import base64, urllib.request
import os, json, uuid, shutil, subprocess, re
from typing import List, Dict, Any
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Header, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from google import genai
from google.genai import types
import openpyxl
from openpyxl.styles import Font, Alignment, Border, Side, PatternFill
from docx import Document
from docx.shared import Pt, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
import sqlite3, secrets
from datetime import datetime, timedelta, timezone
from PIL import Image, ImageEnhance, ImageOps
import io
import time as _dev_time
import time, random
import threading
from concurrent.futures import ThreadPoolExecutor
import zipfile
from dc_hook import send_dc

app = FastAPI(title="GEN SCANNER API")
os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")

WIB = timezone(timedelta(hours=7))
DB_PATH = "/app/data/monitoring.db" if os.path.exists("/app/data") else "/DATA/SSD500/gen-scanner/data/monitoring.db"
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
ADMIN_MASTER_KEY = os.getenv("ADMIN_MASTER_KEY", "GENKEI-ADMIN-2026").strip()

def _db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def _init_mon_db():
    with _db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS access_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_code TEXT UNIQUE NOT NULL,
            label TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            is_active INTEGER DEFAULT 1,
            scan_count INTEGER DEFAULT 0,
            last_used TEXT DEFAULT ''
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            key_code TEXT NOT NULL,
            label TEXT DEFAULT '',
            action TEXT NOT NULL,
            detail TEXT DEFAULT ''
        )""")
_init_mon_db()

def _now_wib():
    return datetime.now(WIB)

def _log_event(key_code: str, label: str, action: str, detail: str = ""):
    try:
        with _db() as c:
            c.execute("INSERT INTO activity_logs (ts, key_code, label, action, detail) VALUES (?,?,?,?,?)",
                      (_now_wib().strftime("%Y-%m-%d %H:%M:%S WIB"), key_code, label, action, detail))
            c.execute("DELETE FROM activity_logs WHERE id NOT IN (SELECT id FROM activity_logs ORDER BY id DESC LIMIT 200)")
    except Exception:
        pass

def _verify_key(raw_key: str):
    k = (raw_key or "").strip()
    if not k:
        raise HTTPException(status_code=401, detail="Access Key wajib diisi")
    if k == ADMIN_MASTER_KEY:
        return {"role": "admin", "key_code": k, "label": "Master Admin", "expires_at": "PERMANEN"}
    with _db() as c:
        row = c.execute("SELECT * FROM access_keys WHERE key_code = ?", (k,)).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="Access Key tidak terdaftar")
        if not row["is_active"]:
            raise HTTPException(status_code=403, detail="Access Key dinonaktifkan oleh Admin")
        exp = datetime.fromisoformat(row["expires_at"])
        if _now_wib() > exp:
            raise HTTPException(status_code=403, detail="Masa berlaku Key 1 bulan sudah habis (Expired)")
        return {"role": "user", "key_code": row["key_code"], "label": row["label"], "expires_at": row["expires_at"]}

def _require_admin(x_access_key: str = Header(default="")):
    info = _verify_key(x_access_key)
    if info["role"] != "admin":
        raise HTTPException(status_code=403, detail="Khusus Master Admin")
    return info

SYSTEM_PASSWORD = os.getenv("APP_PASSWORD", "Sucofindo2026")
RAW_KEYS = os.getenv("GEMINI_API_KEY", "") + "," + os.getenv("OPENROUTER_API_KEY", "")
API_KEYS = [
    k.strip() for k in RAW_KEYS.split(",")
    if k.strip() and (
        k.strip().startswith("AQ.")
        or k.strip().startswith("AIza")
        or k.strip().startswith("sk-or-")
        or k.strip().startswith("gsk_")
    )
]

class LoginRequest(BaseModel):
    password: str = ""
    access_key: str = ""

class CreateKeyRequest(BaseModel):
    label: str = "User Lapangan"
    days: int = 30

@app.get("/")
async def root():
    return FileResponse("static/index.html", headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"})

ACTIVE_DEVICES = {}
KICKED_SESSIONS = set()

def _parse_ua(ua: str) -> str:
    u = (ua or "").lower()
    os_name = "Perangkat Tidak Dikenal"
    if "android" in u:
        m = re.search(r"android\s*([0-9.]+)", u)
        os_name = f"Android {m.group(1)}" if m else "Android HP"
    elif "iphone" in u or "ipad" in u:
        os_name = "iPhone / iOS"
    elif "windows nt 10" in u:
        os_name = "Windows 10/11 PC"
    elif "mac os" in u:
        os_name = "MacOS"
    elif "linux" in u:
        os_name = "Linux PC"
    br = "Browser"
    if "edg/" in u: br = "Edge"
    elif "chrome" in u and "safari" in u: br = "Chrome Mobile" if "mobile" in u else "Chrome"
    elif "firefox" in u: br = "Firefox"
    elif "safari" in u: br = "Safari"
    return f"{os_name} • {br}"

@app.middleware("http")
async def track_active_devices_mw(request: Request, call_next):
    key = request.headers.get("x-access-key", "").strip()
    dev_id = request.headers.get("x-device-id", "").strip()
    if key and dev_id:
        sess_token = f"{key}:{dev_id}"
        if sess_token in KICKED_SESSIONS:
            return JSONResponse(status_code=401, content={"detail": "Sesi diputus oleh Admin"})
        ip = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for") or (request.client.host if request.client else "-")
        ua = request.headers.get("user-agent", "")
        ACTIVE_DEVICES[sess_token] = {
            "id": sess_token,
            "key": key,
            "device": _parse_ua(ua),
            "ip": ip.split(",")[0].strip(),
            "last_seen": _dev_time.time()
        }
    return await call_next(request)

@app.post("/api/ping-device")
async def ping_device(request: Request):
    key = request.headers.get("x-access-key", "").strip()
    dev_id = request.headers.get("x-device-id", "").strip()
    sess_token = f"{key}:{dev_id}"
    if sess_token in KICKED_SESSIONS:
        return JSONResponse(status_code=401, content={"detail": "Sesi diputus oleh Admin"})
    return {"ok": True}

@app.get("/api/admin/devices")
async def list_active_devices(request: Request):
    now = _dev_time.time()
    out = []
    for tok, info in list(ACTIVE_DEVICES.items()):
        age = int(now - info["last_seen"])
        if age > 86400:
            ACTIVE_DEVICES.pop(tok, None)
            continue
        k = info["key"]
        masked = "Master Admin" if len(k) > 12 and not k.startswith("GS-") else (k[:9] + "***" if len(k) > 9 else k)
        status_txt = "Baru saja" if age < 30 else (f"{age//60} mnt lalu" if age < 3600 else f"{age//3600} jam lalu")
        out.append({
            "id": tok,
            "device": info["device"],
            "user_label": masked,
            "ip": info["ip"],
            "online": age < 180,
            "last_seen_text": status_txt
        })
    out.sort(key=lambda x: (not x["online"], x["last_seen_text"]))
    return {"devices": out}

@app.post("/api/admin/devices/kick")
async def kick_active_device(payload: dict):
    tok = payload.get("id", "")
    if tok:
        KICKED_SESSIONS.add(tok)
        ACTIVE_DEVICES.pop(tok, None)
    return {"ok": True}

def _get_sampling_template_path() -> str:
    candidates = [
        "/app/Sampling_vyKU15.docx",
        "/DATA/SSD500/gen-scanner/Sampling_vyKU15.docx",
        "Sampling_vyKU15.docx",
        "/app/static/template_sampling.docx",
        "static/template_sampling.docx",
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    raise FileNotFoundError("Template Sampling (.docx) tidak ditemukan")

@app.post("/api/sampling-docx")
async def build_sampling_docx(request: Request):
    form = await request.form()
    template = form.get("template")
    if template is not None and hasattr(template, "read") and getattr(template, "filename", ""):
        tpl_bytes = await template.read()
    else:
        with open(_get_sampling_template_path(), "rb") as tf:
            tpl_bytes = tf.read()
    in_buf, out_buf = io.BytesIO(tpl_bytes), io.BytesIO()
    raw_photos = []
    for k in ["photo1", "photo2", "photo3", "photo4"]:
        ph = form.get(k)
        if ph is not None and hasattr(ph, "read") and getattr(ph, "filename", ""):
            raw_photos.append(await ph.read())
        else:
            raw_photos.append(None)
    with zipfile.ZipFile(in_buf, "r") as zin:
        pref_slots = ["word/media/image1.jpeg", "word/media/image2.jpeg", "word/media/image3.jpeg", "word/media/image4.png"]
        nmlist = set(zin.namelist())
        doc_slots = [s for s in pref_slots if s in nmlist]
        if len(doc_slots) < 3:
            media_files = sorted([n for n in nmlist if n.startswith("word/media/") and n.lower().endswith((".jpg", ".jpeg", ".png"))])
            doc_slots = [n for n in media_files if zin.getinfo(n).file_size > 30000]
        rmap = {}
        for i, slot in enumerate(doc_slots):
            if i < len(raw_photos) and raw_photos[i] is not None:
                im = ImageOps.exif_transpose(Image.open(io.BytesIO(raw_photos[i]))).convert("RGB")
                im.thumbnail((1200, 1200), Image.Resampling.LANCZOS)
                b = io.BytesIO()
                fmt_out = "PNG" if slot.lower().endswith(".png") else "JPEG"
                im.save(b, format=fmt_out, quality=92)
                rmap[slot] = (b.getvalue(), im.size[0], im.size[1])
        doc_xml = zin.read("word/document.xml").decode("utf-8")
        rels_xml = zin.read("word/_rels/document.xml.rels").decode("utf-8")
        rid_to_slot = {}
        for m in re.finditer(r'<Relationship\b[^>]*>', rels_xml):
            tag = m.group(0)
            mi = re.search(r'Id="([^"]+)"', tag)
            mt = re.search(r'Target="([^"]+)"', tag)
            if mi and mt:
                trg = mt.group(1).lstrip("/")
                if not trg.startswith("word/"):
                    trg = "word/" + trg
                rid_to_slot[mi.group(1)] = trg
        def _fix_drawing(m):
            blk = m.group(0)
            mr = re.search(r'r:embed="([^"]+)"', blk)
            if not mr:
                return blk
            slot = rid_to_slot.get(mr.group(1))
            if slot in rmap:
                _, pw, ph = rmap[slot]
                me = re.search(r'<wp:extent\s+cx="(\d+)"\s+cy="(\d+)"/?>', blk)
                if me and pw > 0 and ph > 0:
                    ocx, ocy = int(me.group(1)), int(me.group(2))
                    if pw > ph:
                        ncx = ocx
                        ncy = int(ocx * ph / pw)
                        if ncy > ocy:
                            ncy = ocy
                            ncx = int(ocy * pw / ph)
                    else:
                        ncy = ocy
                        ncx = int(ocy * pw / ph)
                        if ncx > ocx:
                            ncx = ocx
                            ncy = int(ocx * ph / pw)
                    blk = re.sub(r'<wp:extent\s+cx="\d+"\s+cy="\d+"/?>', f'<wp:extent cx="{ncx}" cy="{ncy}"/>', blk)
                    blk = re.sub(r'<a:ext\s*cx="\d+"\s+cy="\d+"/?>', f'<a:ext cx="{ncx}" cy="{ncy}"/>', blk)
            return blk
        doc_xml = re.sub(r'<w:drawing>[\s\S]*?</w:drawing>', _fix_drawing, doc_xml)
        def _center_tc(m):
            tc = m.group(0)
            if "<w:drawing>" in tc:
                tc = re.sub(r'<w:jc\s+w:val="[^"]+"/>', '<w:jc w:val="center"/>', tc)
                if "<w:jc " not in tc:
                    tc = tc.replace("<w:p>", '<w:p><w:pPr><w:jc w:val="center"/></w:pPr>')
            return tc
        doc_xml = re.sub(r'<w:tc\b[\s\S]*?</w:tc>', _center_tc, doc_xml)
        with zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as zout:
            items = sorted(zin.infolist(), key=lambda x: (0 if x.filename == "[Content_Types].xml" else 1, x.filename))
            for item in items:
                if item.filename == "word/document.xml":
                    zout.writestr(item.filename, doc_xml.encode("utf-8"))
                elif item.filename in rmap:
                    zout.writestr(item.filename, rmap[item.filename][0])
                else:
                    zout.writestr(item.filename, zin.read(item.filename))
    os.makedirs("/tmp/smp_dl", exist_ok=True)
    fid = uuid.uuid4().hex[:10]
    fpath = f"/tmp/smp_dl/{fid}.docx"
    with open(fpath, "wb") as outf:
        outf.write(out_buf.getvalue())
    if request.headers.get("x-dl-mode") == "json":
        return JSONResponse({"url": f"/api/dl-sampling/{fid}"})
    return Response(content=out_buf.getvalue(), media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", headers={"Content-Disposition": 'attachment; filename="FORM_SAMPLING_WITNESS.docx"'})

@app.get("/api/dl-sampling/{fid}")
async def dl_sampling_file(fid: str):
    safe = "".join(c for c in fid if c.isalnum())
    fpath = f"/tmp/smp_dl/{safe}.docx"
    if not os.path.exists(fpath):
        raise HTTPException(status_code=404, detail="File sampling kedaluwarsa, silakan buat ulang.")
    return FileResponse(fpath, media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", filename="FORM_SAMPLING_WITNESS.docx")

@app.post("/api/login")
async def login(req: LoginRequest):
    k = (req.access_key or req.password or "").strip()
    info = _verify_key(k)
    _log_event(info["key_code"], info["label"], "LOGIN", f"Role: {info['role']}")
    return {"status": "ok", "role": info["role"], "label": info["label"], "expires_at": info["expires_at"]}

@app.get("/api/admin/overview")
async def admin_overview(x_access_key: str = Header(default="")):
    _require_admin(x_access_key)
    now = _now_wib()
    with _db() as c:
        rows = c.execute("SELECT * FROM access_keys ORDER BY id DESC").fetchall()
        logs = c.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 60").fetchall()
    keys_out = []
    for r in rows:
        exp = datetime.fromisoformat(r["expires_at"])
        rem = exp - now
        expired = rem.total_seconds() <= 0
        rem_days = max(0, rem.days)
        rem_hours = max(0, int((rem.seconds) // 3600)) if not expired else 0
        keys_out.append({
            "id": r["id"], "key_code": r["key_code"], "label": r["label"],
            "created_at": r["created_at"], "expires_at": exp.strftime("%Y-%m-%d %H:%M WIB"),
            "is_active": bool(r["is_active"]), "expired": expired,
            "remaining": "Expired" if expired else f"{rem_days} hari {rem_hours} jam",
            "scan_count": r["scan_count"], "last_used": r["last_used"] or "-"
        })
    return {"status": "ok", "server_time": now.strftime("%Y-%m-%d %H:%M:%S WIB"), "keys": keys_out, "logs": [dict(l) for l in logs]}

@app.post("/api/admin/keys/create")
async def admin_create_key(req: CreateKeyRequest, x_access_key: str = Header(default="")):
    _require_admin(x_access_key)
    now = _now_wib()
    days = max(1, min(365, int(req.days or 30)))
    exp = now + timedelta(days=days)
    code = f"GS-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
    lbl = (req.label or "User").strip()[:40]
    with _db() as c:
        c.execute("INSERT INTO access_keys (key_code, label, created_at, expires_at, is_active) VALUES (?,?,?,?,1)",
                  (code, lbl, now.strftime("%Y-%m-%d %H:%M WIB"), exp.isoformat()))
    _log_event("ADMIN", "Master Admin", "CREATE_KEY", f"{code} ({lbl}) - {days} hari")
    return {"status": "ok", "key_code": code, "label": lbl, "expires_at": exp.strftime("%Y-%m-%d %H:%M WIB")}

@app.post("/api/admin/keys/{key_id}/extend")
async def admin_extend_key(key_id: int, x_access_key: str = Header(default="")):
    _require_admin(x_access_key)
    now = _now_wib()
    with _db() as c:
        r = c.execute("SELECT * FROM access_keys WHERE id = ?", (key_id,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Key tidak ditemukan")
        base = max(now, datetime.fromisoformat(r["expires_at"]))
        new_exp = base + timedelta(days=30)
        c.execute("UPDATE access_keys SET expires_at = ?, is_active = 1 WHERE id = ?", (new_exp.isoformat(), key_id))
        _log_event("ADMIN", "Master Admin", "EXTEND_KEY", f"{r['key_code']} (+30 hari)")
    return {"status": "ok"}

@app.post("/api/admin/keys/{key_id}/toggle")
async def admin_toggle_key(key_id: int, x_access_key: str = Header(default="")):
    _require_admin(x_access_key)
    with _db() as c:
        r = c.execute("SELECT * FROM access_keys WHERE id = ?", (key_id,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Key tidak ditemukan")
        new_st = 0 if r["is_active"] else 1
        c.execute("UPDATE access_keys SET is_active = ? WHERE id = ?", (new_st, key_id))
        _log_event("ADMIN", "Master Admin", "TOGGLE_KEY", f"{r['key_code']} -> {'AKTIF' if new_st else 'NONAKTIF'}")
    return {"status": "ok"}

@app.delete("/api/admin/keys/{key_id}")
async def admin_delete_key(key_id: int, x_access_key: str = Header(default="")):
    _require_admin(x_access_key)
    with _db() as c:
        r = c.execute("SELECT * FROM access_keys WHERE id = ?", (key_id,)).fetchone()
        if r:
            c.execute("DELETE FROM access_keys WHERE id = ?", (key_id,))
            _log_event("ADMIN", "Master Admin", "DELETE_KEY", r["key_code"])
    return {"status": "ok"}

def get_template_path() -> str:
    for p in ["template_aql.xlsx", "Formulir AQL.xlsx", "/app/template_aql.xlsx", "/app/Formulir AQL.xlsx"]:
        if os.path.exists(p):
            return p
    raise FileNotFoundError("template_aql.xlsx tidak ditemukan")

def call_openai_compat_vision(url: str, api_key: str, model: str, image_bytes_list: List[bytes], prompt_text: str) -> dict:
    content = [{"type": "text", "text": prompt_text + "\nBALAS HANYA DENGAN JSON VALID TANPA TEKS TAMBAHAN."}]
    for b in image_bytes_list:
        b64 = base64.b64encode(b).decode("utf-8")
        content.append({"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{b64}"}})
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": content}],
        "temperature": 0.0
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://gensucofindo.my.id",
        "X-Title": "GEN SCANNER",
        "User-Agent": "Mozilla/5.0"
    })
    with urllib.request.urlopen(req, timeout=18) as resp:
        raw_str = resp.read().decode("utf-8", errors="ignore")
        if not raw_str.strip():
            raise ValueError(f"Empty body HTTP {resp.status} dari {model}")
        try:
            raw = json.loads(raw_str)
        except Exception:
            raise ValueError(f"Non-JSON HTTP {resp.status}: {raw_str[:180]}")
        msg = raw["choices"][0]["message"]
        txt = (msg.get("content") or msg.get("reasoning") or "").strip()
        s_idx = txt.find("{")
        e_idx = txt.rfind("}")
        if s_idx != -1 and e_idx != -1 and e_idx > s_idx:
            txt = txt[s_idx:e_idx+1]
        if not txt:
            raise ValueError(f"Respon AI kosong untuk model {model}")
        return json.loads(txt)

def compress_img(b: bytes, max_dim=2200, q=92) -> bytes:
    try:
        im = ImageOps.exif_transpose(Image.open(io.BytesIO(b))).convert("RGB")
        if max(im.size) > max_dim:
            im.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
        im = ImageEnhance.Contrast(im).enhance(1.18)
        im = ImageEnhance.Sharpness(im).enhance(1.35)
        out = io.BytesIO()
        im.save(out, format="JPEG", quality=q, optimize=True)
        return out.getvalue()
    except Exception:
        return b

def call_gemini_ocr(image_bytes_list: List[bytes], prompt_text: str) -> dict:
    image_bytes_list = [compress_img(b) for b in image_bytes_list]
    if not API_KEYS:
        raise HTTPException(status_code=500, detail="API Key belum diatur")
    last_err = None

    for key in API_KEYS:
        if key.startswith("sk-or-"):
            or_models = ["google/gemma-4-26b-a4b-it:free", "nvidia/nemotron-3.5-super-vl:free", "google/gemma-4-31b-it:free"]
            for m_or in or_models:
                try:
                    return call_openai_compat_vision("https://openrouter.ai/api/v1/chat/completions", key, m_or, image_bytes_list, prompt_text)
                except Exception as e:
                    last_err = e
        elif key.startswith("gsk_"):
            for m_gq in ["meta-llama/llama-4-scout-17b-16e-instruct", "llama-3.2-90b-vision-preview"]:
                try:
                    return call_openai_compat_vision("https://api.groq.com/openai/v1/chat/completions", key, m_gq, image_bytes_list, prompt_text)
                except Exception as e:
                    last_err = e
        else:
            for m_name in ["gemini-3.5-flash-lite", "gemini-2.5-flash", "gemini-2.5-flash-lite"]:
                try:
                    g_url = f"https://generativelanguage.googleapis.com/v1beta/models/{m_name}:generateContent"
                    parts_payload = [{"text": prompt_text}]
                    for b in image_bytes_list:
                        parts_payload.append({"inline_data": {"mime_type": "image/jpeg", "data": base64.b64encode(b).decode("utf-8")}})
                    g_body = json.dumps({
                        "contents": [{"parts": parts_payload}],
                        "generationConfig": {"temperature": 0.0, "responseMimeType": "application/json", **({"thinkingConfig": {"thinkingBudget": 4096}} if ("2.5-flash" in m_name and "lite" not in m_name) else {})}
                    }).encode("utf-8")
                    g_req = urllib.request.Request(g_url, data=g_body, headers={"x-goog-api-key": key, "Content-Type": "application/json"})
                    with urllib.request.urlopen(g_req, timeout=90) as g_resp:
                        g_raw = json.loads(g_resp.read().decode("utf-8"))
                    t_gem = g_raw["candidates"][0]["content"]["parts"][0]["text"].strip()
                    s_g, e_g = t_gem.find("{"), t_gem.rfind("}")
                    t_gem = t_gem[s_g:e_g+1] if s_g != -1 and e_g > s_g else t_gem
                    return json.loads(t_gem)
                except Exception as e:
                    last_err = e

    raise HTTPException(status_code=429, detail=f"Semua kuota API Key penuh: {last_err}")

SCAN_JOBS = {}

def _run_scan_job(job_id: str, mode: str, imgs: list):
    try:
        if mode == "aql":
            prompt = """Ekstrak form AQL (FOR/MIN-OPS/114) ke JSON ringkas:
{"m":{"no_ketel":"","tonnage":"","tanggal":"","marking":"","brand":"","jumlah_sample":""},"blocks":[{"marking":"","serial_number":"","ingot_dari":0,"ingot_sampai":0}],"r":[["marking",1,"berat","pa","la","tinggi","pb","lb","serial_number"]]}
Aturan KETELITIAN TINGGI & ZERO-SKIP (WAJIB DIPATUHI 100%):
1. BACA SETIAP BARIS & SEL TANPA TERLEWAT: Periksa nomor urut "Ingot ke" secara berurutan dari baris pertama hingga baris terakhir di foto. DILARANG melompati baris atau mengosongkan kolom mana pun.
2. ATURAN MARKING & SERIAL NUMBER (PENGAPIT ATAS-BAWAH & GARIS BATAS): Pada formulir fisik, Marking dan Serial Number sering hanya ditulis di baris awal & baris akhir setiap kelompok lot (dibatasi garis horizontal di tabel). Perhatikan garis horizontal pembatas tersebut secara teliti, lalu WAJIB isi penuh nilai Marking dan Serial Number yang tepat ke SETIAP baris di dalam kelompok lot tersebut (jangan kosong dan jangan menyeberangi garis batas ke kelompok berikutnya!).
3. KETELITIAN DIGIT DI TEPI GARIS TABEL: Perhatikan angka yang menempel di garis vertikal merah/hitam agar digit pertama tidak hilang (contoh "26.0" bukan "6.0", "501.3" bukan "01.3", "498.3" bukan "98.3"). Gunakan acuan rentang ukuran pada keterangan bawah form (PA: 410-540, PB: 270-390, LA: 100-160, LB: 88-125, Tinggi: 64-125) untuk memverifikasi kelengkapan digit.
4. PRESISI ANGKA ASLI: Semua angka (berat,pa,la,tinggi,pb,lb) WAJIB berupa STRING bertanda kutip persis sesuai tulisan tangan di foto (contoh "27.0" ditulis "27.0", "26" ditulis "26", "70.02" ditulis "70.02"). DILARANG membulatkan atau menambah angka 0 yang tidak ditulis.
5. TANDA RAGU [?]: Jika ada angka/huruf yang buram, tercoret, atau tertutup garis, WAJIB tambahkan "[?]" di belakangnya (contoh "26.0[?]" atau "[?]").
6. PEMETAAN BLOK GARIS BATAS ("blocks"): Sebelum mengisi "r", periksa kolom paling kiri (Marking) dan paling kanan (Serial Number) beserta GARIS HORIZONTAL PEMBATAS di dalam tabel. Catat setiap blok lot di "blocks" dengan rentang nomor urut "ingot_dari" s/d "ingot_sampai" secara eksak mengikuti garis batas horizontal (jangan menebak kelipatan 10 — ikuti garis horizontal fisik di foto!).
7. AUDIT VERIFIKASI SUPER KETAT & ATURAN BAKU MARKING (DILARANG MENEBAK): Output "r" berisi array tepat 9 elemen per baris: [marking, ingot_ke, berat, pa, la, tinggi, pb, lb, serial_number]. ATURAN BAKU WARNA MARKING: Warna pada kolom Marking HANYA ADA 4 PILIHAN RESMI yaitu: BLACK, RED, BLUE, atau GREEN (diikuti nomor 4 digit, contoh: BLACK 0893, RED 0124, BLUE 0451, GREEN 0712). DILARANG keras menulis nama warna/kata lain selain BLACK, RED, BLUE, atau GREEN! Jika tulisan warna atau 4 digit nomornya kurang jelas/meragukan, wajib beri tanda [?]. PERIKSA JUMLAH TULISAN & BLOK KOTAK PER KOLOM: Hitung dengan teliti jumlah baris tulisan di dalam setiap kotak kolom Marking (misalnya jika 1 kotak memuat 2 kode marking seperti BLACK 0893 dan BLACK 0894 untuk 14 baris ingot, bagi dan tetapkan dengan cermat sesuai batas garis horizontal di foto). Bedakan secara teliti angka 3 vs 5 vs 6 vs 8 vs 9, dan pastikan nomor marking naik berurutan dari atas ke bawah. PERIKSA JUMLAH DIGIT & KELENGKAPAN SETIAP KOLOM: Pastikan jumlah digit setiap kolom sesuai standar (Berat 2 digit + 1 desimal, PA 3 digit + 1 desimal, LA 3 digit + 1 desimal, Tinggi 2 digit + 2 desimal, PB 3 digit + 1 desimal, LB 3 digit + 1 desimal, Serial Number 7 digit). Jika ada kolom yang terpotong (seperti Serial Number di luar foto), kosong, bertumpuk, atau ragu walau 1 digit saja, DILARANG mengarang dan WAJIB tulis "[?]" pada sel tersebut."r" berisi array tepat 9 elemen per baris: [marking, ingot_ke, berat, pa, la, tinggi, pb, lb, serial_number]. PERHATIAN KHUSUS KOLOM MARKING (KOLOM 1): Periksa setiap digit kode marking dengan sangat teliti (bedakan dengan cermat antara angka 3, 5, 6, 8, dan 9 — contoh: BLACK 0893 memiliki lengkungan atas-bawah terbuka di kiri, BUKAN 0895!). Jangan pernah menyalin marking dari blok bawah ke blok atas; pastikan urutan nomor marking dari atas ke bawah logis dan sesuai tulisan asli di setiap blok kotak. Jika tulisan marking meragukan, beri tanda [?]. PERHATIAN KHUSUS SERIAL NUMBER (KOLOM 9): Jika kolom Serial Number di foto terpotong, di luar bingkai foto, kosong, atau tidak terbaca jelas, DILARANG KERAS mengarang atau menebak nomor seri! Wajib tulis "[?]" pada baris tersebut. CEK ULANG setiap digit Berat, PA, LA, Tinggi, PB, dan LB satu per satu. Jika ragu atau tulisan bertumpuk/jelek, tulis "[?]" (atau angka terbaik diikuti "[?]") agar dikoreksi manual."r" berisi array tepat 9 elemen per baris: [marking, ingot_ke, berat, pa, la, tinggi, pb, lb, serial_number]. Baca setiap foto dan setiap sel satu per satu dengan sangat teliti, lalu CEK ULANG kecocokan setiap digit dengan tulisan tangan di foto. JANGAN PERNAH menafsirkan atau mengarang angka/huruf dari tulisan tangan yang jelek, tercoret, bertumpuk, terpotong, atau meragukan. Jika setelah dicek ulang tulisan tangan masih ragu atau tidak terbaca jelas: tuliskan "[?]" (atau angka terbaik diikuti "[?]", contoh "501.3[?]") pada sel tersebut agar operator memeriksa manual. Pastikan kolom PA, LA, Tinggi, PB, dan LB tidak tertukar."r" berisi array tepat 9 elemen per baris: [marking, ingot_ke, berat, pa, la, tinggi, pb, lb, serial_number]. Periksa setiap foto dan setiap kolom satu per satu dengan sangat teliti (jangan tertukar antara PA, LA, Tinggi, PB, dan LB; pastikan LA dan LB selalu terbaca). Jika ada angka/tulisan kurang jelas tambahkan tanda [?] di belakangnya agar operator mengoreksi. "m.marking" berisi daftar lot di kanan atas, "m.brand" berisi nama brand."""
        else:
            prompt = """Salin 100% isi setiap foto dokumen persis sesuai struktur, urutan, dan proporsi ukuran aslinya ke JSON:
{"pages":[{"orientation":"portrait","title":"","header_notes":"","tables":[{"col_ratios":[],"headers":[],"rows":[[]]}],"footer_notes":""}]}
Aturan WAJIB:
1. Jika foto miring, baca sesuai arah tulisan tegak; isi "orientation" dengan "landscape" jika melebar ke samping atau "portrait" jika memanjang ke bawah.
2. Isi "col_ratios" dengan persentase lebar tiap kolom tabel sesuai ukuran di foto (total 100, misal [6,24,20,12,38]).
3. Salin SEMUA tulisan kata-kata, paragraf, judul, nomor, tabel, tanda tangan, catatan, maupun angka 100% detail persis foto. DILARANG meringkas, mengubah kata, membulatkan, atau mengurangi digit angka (misal "27.0" tetap "27.0").
4. AUDIT VERIFIKASI KETAT & ANTI-MENGARANG (SEMUA DOKUMEN TULISAN TANGAN MAUPUN KETIKAN): Baca setiap baris, kolom tabel, catatan, nominal angka, dan teks secara berurutan dari atas ke bawah dengan sangat teliti lalu CEK ULANG terhadap foto asli. Jika sel di kolom kiri/kanan digabung (merged) atau diapit garis batas kelompok, isi nilainya ke setiap baris dalam kelompok tersebut. DILARANG KERAS menebak atau mengarang tulisan tangan yang jelek, tercoret, bertumpuk, kabur, atau terpotong di tepi foto! Jika tidak 100% pasti terbaca jelas, WAJIB tulis "[?]" (atau hasil bacaan terbaik diikuti "[?]", contoh: "15.000[?]") agar diperiksa manual. Isi "title" dengan judul utama dokumen secara singkat dan akurat (untuk nama file). 1 foto = 1 objek pages."""

        total = len(imgs)
        done_count = [0]
        lock = threading.Lock()
        def _proc_one(idx_img):
            idx, b = idx_img
            time.sleep((idx % 4) * 1.5 + (idx // 4) * 4.0)
            for attempt in range(8):
                try:
                    res_one = call_gemini_ocr([b], prompt)
                    with lock:
                        done_count[0] += 1
                        SCAN_JOBS[job_id]["progress"] = f"Selesai {done_count[0]} dari {total} foto..."
                    return res_one
                except Exception:
                    if attempt == 4:
                        raise
                    time.sleep(1.5 + random.uniform(0.3, 1.5))
        SCAN_JOBS[job_id]["progress"] = f"Memindai 0 dari {total} foto..."
        with ThreadPoolExecutor(max_workers=min(max(2, len(API_KEYS)), max(1, total))) as ex:
            parts = list(ex.map(_proc_one, enumerate(imgs)))

        for d in parts:
            if isinstance(d, dict) and "r" in d and "rows" not in d:
                d["metadata"] = d.pop("m", {})
                norm_rows = []
                for row in (d.pop("r") or []):
                    if isinstance(row, list) and len(row) >= 9:
                        norm_rows.append({"marking":row[0],"ingot_ke":row[1],"berat":row[2],"pa":row[3],"la":row[4],"tinggi":row[5],"pb":row[6],"lb":row[7],"serial_number":row[8]})
                    elif isinstance(row, dict):
                        norm_rows.append(row)
                d["rows"] = norm_rows

        merged = None
        for d in parts:
            if not merged:
                merged = d
            else:
                if isinstance(d.get("rows"), list):
                    merged["rows"] = (merged.get("rows") or []) + d["rows"]
                if isinstance(d.get("pages"), list):
                    merged["pages"] = (merged.get("pages") or []) + d["pages"]
                if isinstance(d.get("metadata"), dict):
                    m = merged.setdefault("metadata", {})
                    for k, v in d["metadata"].items():
                        if v and not m.get(k):
                            m[k] = v
                for tk in ("raw_text", "markdown", "text"):
                    if d.get(tk):
                        merged[tk] = (merged.get(tk) or "") + "\n\n" + d[tk]
        if not merged:
            merged = {"rows": [], "pages": [], "metadata": {}}
        if mode == "aql" and isinstance(merged.get("rows"), list):
            last_mk, last_sn = "", ""
            for r_item in merged["rows"]:
                mk_v = str(r_item.get("marking", "") or "").strip()
                sn_v = str(r_item.get("serial_number", "") or "").strip()
                if mk_v and mk_v not in ("-", "[?]"):
                    last_mk = mk_v
                elif last_mk:
                    r_item["marking"] = last_mk
                if sn_v and sn_v not in ("-", "[?]"):
                    last_sn = sn_v
                elif last_sn:
                    r_item["serial_number"] = last_sn
                for col_k in ("marking", "ingot_ke", "berat", "pa", "la", "tinggi", "pb", "lb", "serial_number"):
                    if not str(r_item.get(col_k, "") or "").strip():
                        r_item[col_k] = "[?]"
        if mode == "aql":
            all_blocks = []
            for p_d in parts:
                if isinstance(p_d, dict) and isinstance(p_d.get("blocks"), list):
                    all_blocks.extend(p_d["blocks"])
            if all_blocks and isinstance(merged.get("rows"), list):
                for r_item in merged["rows"]:
                    try:
                        ik = int(re.sub(r"[^0-9]", "", str(r_item.get("ingot_ke", ""))))
                    except Exception:
                        ik = None
                    if ik is not None:
                        for blk in all_blocks:
                            try:
                                if int(blk.get("ingot_dari", 0)) <= ik <= int(blk.get("ingot_sampai", 0)):
                                    if str(blk.get("marking", "") or "").strip():
                                        r_item["marking"] = str(blk["marking"]).strip()
                                    if str(blk.get("serial_number", "") or "").strip():
                                        r_item["serial_number"] = str(blk["serial_number"]).strip()
                                    break
                            except Exception:
                                pass
        merged["mode"] = mode
        SCAN_JOBS[job_id] = {"status": "done", "result": merged}
    except Exception as e:
        err_msg = getattr(e, "detail", str(e))
        SCAN_JOBS[job_id] = {"status": "error", "error": err_msg}

@app.post("/api/scan")
async def scan_documents(mode: str = Form("aql"), files: List[UploadFile] = File(...), x_access_key: str = Header(default="")):
    if x_access_key:
        info = _verify_key(x_access_key)
        now_s = _now_wib().strftime("%Y-%m-%d %H:%M:%S WIB")
        if info["role"] == "user":
            with _db() as c:
                c.execute("UPDATE access_keys SET scan_count = scan_count + 1, last_used = ? WHERE key_code = ?", (now_s, info["key_code"]))
        _log_event(info["key_code"], info["label"], f"SCAN_{mode.upper()}", f"{len(files)} foto")
    if not files:
        raise HTTPException(status_code=400, detail="Tidak ada foto")
    imgs = [await f.read() for f in files]
    job_id = uuid.uuid4().hex[:12]
    SCAN_JOBS[job_id] = {"status": "processing", "progress": f"Menyiapkan {len(imgs)} foto..."}
    threading.Thread(target=_run_scan_job, args=(job_id, mode, imgs), daemon=True).start()
    return JSONResponse(content={"job_id": job_id, "status": "processing"})

@app.get("/api/scan_status/{job_id}")
async def scan_status(job_id: str):
    job = SCAN_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job tidak ditemukan atau server baru restart")
    return JSONResponse(content=job)

def safe_write(ws, r, c, val):
    cell = ws.cell(row=r, column=c)
    if isinstance(cell, openpyxl.cell.cell.MergedCell):
        for rng in ws.merged_cells.ranges:
            if cell.coordinate in rng:
                ws.cell(row=rng.min_row, column=rng.min_col, value=val)
                return
    else:
        cell.value = val

def fill_aql_excel_template(data: Dict[str, Any], out_xlsx_path: str):
    wb = openpyxl.load_workbook(get_template_path())
    ws = wb.active
    meta = data.get("metadata", {})
    rows = data.get("rows", [])

    ws.column_dimensions["A"].width = 14.5
    ws.column_dimensions["I"].width = 22.0

    unique_mks = []
    for r in rows:
        m = str(r.get("marking") or "").replace("/", "").strip()
        if m and m not in unique_mks:
            unique_mks.append(m)
    if len(unique_mks) >= 2:
        first_mk = unique_mks[0]
        last_num = unique_mks[-1].split()[-1]
        raw_mk = f"{first_mk} - {last_num}"
    elif len(unique_mks) == 1:
        raw_mk = unique_mks[0]
    else:
        raw_mk = str(meta.get("marking") or "").strip()
    mk_header = " ".join(raw_mk.replace("/", " ").split()).strip()

    ingot_to_row = {}
    for r_idx in range(1, ws.max_row + 1):
        vb_raw = ws.cell(row=r_idx, column=2).value
        va_raw = str(ws.cell(row=r_idx, column=1).value or "").upper()
        if "MARKING" in va_raw or "FORMULIR" in va_raw or "NO." in va_raw:
            continue
        vb_str = str(vb_raw or "").strip().split(".")[0]
        if vb_str.isdigit():
            v_num = int(vb_str)
            if 1 <= v_num <= 250 and v_num not in ingot_to_row:
                ingot_to_row[v_num] = r_idx

    last_sn = ""
    for item in rows:
        sn_now = str(item.get("serial_number") or "").strip()
        if sn_now and "[?]" not in sn_now and sn_now.lower() not in ["-", "none", "null"]:
            last_sn = sn_now
        elif "[?]" in sn_now:
            last_sn = ""
        elif last_sn:
            item["serial_number"] = last_sn

    font_cell = Font(name="Arial", size=9)
    font_mk_hdr = Font(name="Arial", size=8.5, bold=True)
    font_blue = Font(name="Arial", size=9, bold=True, color="0000FF")
    fill_blue = PatternFill(start_color="D9E1F2", end_color="D9E1F2", fill_type="solid")
    font_red = Font(name="Arial", size=9, bold=True, color="FF0000")
    fill_red = PatternFill(start_color="FCE4D6", end_color="FCE4D6", fill_type="solid")
    align_c = Alignment(horizontal="center", vertical="center")
    align_l = Alignment(horizontal="left", vertical="center")
    align_mk = Alignment(horizontal="left", vertical="center", shrink_to_fit=True)

    limits = {
        3: (18.0, 32.0),
        4: (410.0, 540.0),
        5: (100.0, 160.0),
        6: (64.0, 125.0),
        7: (270.0, 390.0),
        8: (88.0, 125.0),
    }

    written_rows = set()
    for idx, item in enumerate(rows):
        try:
            inum = int(str(item.get("ingot_ke", idx + 1)).strip().split(".")[0])
        except Exception:
            inum = idx + 1
        tr = ingot_to_row.get(inum)
        if not tr:
            continue
        written_rows.add(tr)
        mk = str(item.get("marking") or "").replace("/", "").strip()
        val_la = item.get("la") if item.get("la") not in [None, ""] else item.get("ia", "")
        val_lb = item.get("lb") if item.get("lb") not in [None, ""] else item.get("ib", "")
        vals = [mk, inum, item.get("berat", ""), item.get("pa", ""), val_la, item.get("tinggi", ""), item.get("pb", ""), val_lb, str(item.get("serial_number", ""))]
        for col_i, val in enumerate(vals, start=1):
            s_val = str(val if val is not None else "").strip()
            num_fmt = None
            write_val = s_val
            if col_i in limits and "[?]" not in s_val and s_val != "":
                norm_s = s_val.replace(",", ".")
                try:
                    write_val = float(norm_s)
                    if "." in norm_s:
                        dec_len = len(norm_s.split(".", 1)[1])
                        num_fmt = "0." + ("0" * dec_len) if dec_len > 0 else "0"
                    else:
                        num_fmt = "0"
                except Exception:
                    write_val = s_val
            safe_write(ws, tr, col_i, write_val)
            c = ws.cell(tr, col_i)
            if num_fmt:
                c.number_format = num_fmt
            c.alignment = align_l if col_i == 9 else align_c
            if "[?]" in s_val:
                c.font = font_blue
                c.fill = fill_blue
            elif col_i in limits:
                try:
                    num = float(s_val.replace(",", "."))
                    mn, mx = limits[col_i]
                    if num < mn or num > mx:
                        c.font = font_red
                        c.fill = fill_red
                    else:
                        c.font = font_cell
                except Exception:
                    c.font = font_cell
            else:
                c.font = font_cell

    page_starts = [r for r in range(1, ws.max_row + 1) if "FORMULIR" in str(ws.cell(r, 1).value or "").upper()]
    if not page_starts:
        page_starts = [1]

    tgl_raw = str(meta.get("tanggal") or "").strip()
    b_map = {"01":"Januari","02":"Februari","03":"Maret","04":"April","05":"Mei","06":"Juni","07":"Juli","08":"Agustus","09":"September","10":"Oktober","11":"November","12":"Desember"}
    pts = [p.strip() for p in tgl_raw.replace("/","-").split("-") if p.strip()]
    tgl_indo = f"{pts[0].zfill(2)} {b_map[pts[1]]} {pts[2]}" if len(pts) == 3 and pts[1] in b_map else tgl_raw

    for p_idx, p_start in enumerate(page_starts):
        p_end = (page_starts[p_idx + 1] - 1) if (p_idx + 1 < len(page_starts)) else ws.max_row
        has_data = any(p_start <= r <= p_end for r in written_rows)
        for r_idx in range(p_start, p_end + 1):
            lbl_a = str(ws.cell(row=r_idx, column=1).value or "").strip().upper()
            lbl_g = str(ws.cell(row=r_idx, column=7).value or "").strip().upper()
            if has_data:
                if "NO. KETEL" in lbl_a and meta.get("no_ketel"):
                    safe_write(ws, r_idx, 4, f": {meta['no_ketel']}")
                if "TONNAGE" in lbl_a and meta.get("tonnage"):
                    safe_write(ws, r_idx, 4, f": {meta['tonnage']}")
                if "TANGGAL" in lbl_a and tgl_indo:
                    safe_write(ws, r_idx, 4, f": {tgl_indo}")
                if "MARKING" in lbl_g and mk_header:
                    safe_write(ws, r_idx, 9, f": {mk_header}")
                    c_mk = ws.cell(row=r_idx, column=9)
                    c_mk.font = font_mk_hdr
                    c_mk.alignment = align_mk
                    if not ws.row_dimensions[r_idx].height or ws.row_dimensions[r_idx].height < 16:
                        ws.row_dimensions[r_idx].height = 16.5
                if "BRAND" in lbl_g and meta.get("brand"):
                    safe_write(ws, r_idx, 9, f": {meta['brand']}")
                if "JUMLAH SAMPLE" in lbl_g:
                    jml = meta.get("jumlah_sample") or str(len(rows))
                    safe_write(ws, r_idx, 9, f": {jml}")
                if "MUNTOK" in lbl_g and tgl_indo:
                    safe_write(ws, r_idx, 7, f"Muntok, {tgl_indo}")
            else:
                if any(k in lbl_a for k in ["NO. KETEL", "TONNAGE", "TANGGAL"]):
                    safe_write(ws, r_idx, 4, ":")
                if any(k in lbl_g for k in ["MARKING", "BRAND", "JUMLAH SAMPLE"]):
                    safe_write(ws, r_idx, 9, ":")

    wb.save(out_xlsx_path)

def build_general_excel(data: Dict[str, Any], out_xlsx_path: str):
    wb = openpyxl.Workbook()
    default_s = wb.active
    thin = Side(border_style="thin", color="000000")
    bdr = Border(left=thin, right=thin, top=thin, bottom=thin)
    fill = PatternFill(start_color="E5E7EB", end_color="E5E7EB", fill_type="solid")
    pages = data.get("pages", []) or [{"title": "Hasil Scan"}]
    from openpyxl.utils import get_column_letter
    for idx, p in enumerate(pages):
        ws = wb.create_sheet(title=f"Halaman_{idx+1}")
        is_land = str(p.get("orientation", "")).lower() == "landscape"
        ws.page_setup.paperSize = ws.PAPERSIZE_A4
        ws.page_setup.orientation = ws.ORIENTATION_LANDSCAPE if is_land else ws.ORIENTATION_PORTRAIT
        ws.sheet_properties.pageSetUpPr.fitToPage = True
        ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = 1, 0
        total_w, col_widths, r_curr = (135 if is_land else 95), {}, 1
        if p.get("title"):
            c = ws.cell(row=r_curr, column=1, value=p["title"]); c.font = Font(bold=True, size=12); r_curr += 1
        for ln in str(p.get("header_notes") or "").splitlines():
            if ln.strip(): ws.cell(row=r_curr, column=1, value=ln).font = Font(size=10); r_curr += 1
        r_curr += 1
        for tbl in p.get("tables", []):
            hdr, rws = tbl.get("headers") or [], tbl.get("rows") or []
            nc = max(len(hdr), max((len(r) for r in rws), default=0))
            rats = tbl.get("col_ratios") or []
            if len(rats) == nc and sum(rats) > 0:
                for ci in range(1, nc + 1): col_widths[ci] = max(col_widths.get(ci, 8), round((rats[ci-1]/sum(rats))*total_w, 1))
            if hdr:
                mh = 1
                for ci, h in enumerate(hdr, 1):
                    th = str(h or ""); c = ws.cell(row=r_curr, column=ci, value=th)
                    c.font, c.fill, c.border, c.alignment = Font(bold=True, size=10), fill, bdr, Alignment(horizontal="center", vertical="center", wrap_text=True)
                    col_widths.setdefault(ci, max(12, min(48, len(th) + 5)))
                    w = max(8, int(col_widths[ci]))
                    mh = max(mh, sum(max(1, (len(s)+w-1)//w) for s in (th.splitlines() or [""])))
                ws.row_dimensions[r_curr].height = max(22, mh * 15 + 6); r_curr += 1
            for rw in rws:
                mr = 1
                for ci, v in enumerate(rw, 1):
                    tv = str(v if v is not None else ""); c = ws.cell(row=r_curr, column=ci, value=tv)
                    c.font, c.border, c.alignment = Font(size=10), bdr, Alignment(vertical="top", wrap_text=True)
                    col_widths.setdefault(ci, max(10, min(50, max((len(s) for s in tv.splitlines()), default=8) + 4)))
                    w = max(8, int(col_widths[ci]))
                    mr = max(mr, sum(max(1, (len(s)+w-1)//w) for s in (tv.splitlines() or [""])))
                ws.row_dimensions[r_curr].height = max(20, mr * 15 + 6); r_curr += 1
            r_curr += 1
        for ln in str(p.get("footer_notes") or "").splitlines():
            if ln.strip(): ws.cell(row=r_curr, column=1, value=ln).font = Font(size=10); r_curr += 1
        for ci, w in col_widths.items(): ws.column_dimensions[get_column_letter(ci)].width = max(7, min(65, w))
    wb.remove(default_s)
    wb.save(out_xlsx_path)

def build_word_doc(data: Dict[str, Any], out_docx_path: str):
    doc = Document()
    for s in doc.sections:
        s.page_width, s.page_height = Cm(21.0), Cm(29.7)
        s.top_margin = s.bottom_margin = s.left_margin = s.right_margin = Cm(1.2)
    if data.get("mode") == "aql":
        meta, rows = data.get("metadata", {}), data.get("rows", [])
        p = doc.add_paragraph("FORMULIR INSPEKSI INGOT TIMAH (AQL) - FOR/MIN-OPS/114")
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER; p.runs[0].bold = True
        doc.add_paragraph(f"Ketel: {meta.get('no_ketel','-')} | Tonnage: {meta.get('tonnage','-')} | Tgl: {meta.get('tanggal','-')} | Marking: {meta.get('marking','-')} | Brand: {meta.get('brand','-')} | Sample: {meta.get('jumlah_sample','-')}")
        hdr = ["Marking","Ingot ke","Berat (Kg)","PA (mm)","LA (mm)","Tinggi (mm)","PB (mm)","LB (mm)","Serial Number"]
        t = doc.add_table(rows=1, cols=9); t.style = "Table Grid"
        for i, h in enumerate(hdr): t.rows[0].cells[i].text = h
        for it in rows:
            rc = t.add_row().cells
            vals = [it.get("marking",""), it.get("ingot_ke",""), it.get("berat",""), it.get("pa",""), it.get("la",""), it.get("tinggi",""), it.get("pb",""), it.get("lb",""), it.get("serial_number","")]
            for i, v in enumerate(vals): rc[i].text = str(v)
    else:
        from docx.enum.section import WD_ORIENT
        for idx, p in enumerate(data.get("pages", []) or [{"title": "Hasil Scan"}]):
            is_land = str(p.get("orientation", "")).lower() == "landscape"
            sec = doc.sections[0] if idx == 0 else doc.add_section()
            sec.orientation = WD_ORIENT.LANDSCAPE if is_land else WD_ORIENT.PORTRAIT
            sec.page_width, sec.page_height = (Cm(29.7), Cm(21.0)) if is_land else (Cm(21.0), Cm(29.7))
            sec.top_margin = sec.bottom_margin = sec.left_margin = sec.right_margin = Cm(1.2)
            usable = (29.7 if is_land else 21.0) - 2.4
            if p.get("title"):
                pt = doc.add_paragraph(str(p["title"])); pt.alignment = WD_ALIGN_PARAGRAPH.CENTER
                if pt.runs: pt.runs[0].bold = True; pt.runs[0].font.size = Pt(12)
            if p.get("header_notes"): doc.add_paragraph(str(p["header_notes"]))
            for tbl in p.get("tables", []):
                hdr, trw = tbl.get("headers") or [], tbl.get("rows") or []
                cols = max(len(hdr), max((len(r) for r in trw), default=0))
                if cols <= 0: continue
                t = doc.add_table(rows=0, cols=cols); t.style = "Table Grid"; t.autofit = False
                rats = tbl.get("col_ratios") or []
                ccm = [Cm(round((r/sum(rats))*usable, 2)) for r in rats] if (len(rats)==cols and sum(rats)>0) else [Cm(round(usable/cols, 2))]*cols
                if hdr:
                    rc = t.add_row().cells
                    for i, h in enumerate(hdr):
                        rc[i].width, rc[i].text = ccm[i], str(h or "")
                        for pr in rc[i].paragraphs:
                            for rn in pr.runs: rn.bold = True; rn.font.size = Pt(9)
                for r in trw:
                    rc = t.add_row().cells
                    for i in range(cols):
                        rc[i].width, rc[i].text = ccm[i], str(r[i] if i < len(r) and r[i] is not None else "")
                        for pr in rc[i].paragraphs:
                            for rn in pr.runs: rn.font.size = Pt(9)
                doc.add_paragraph("")
            if p.get("footer_notes"): doc.add_paragraph(str(p["footer_notes"]))
    doc.save(out_docx_path)

_orig_fill_aql = fill_aql_excel_template
_orig_build_word = build_word_doc

def _group_rows_by_marking(rows):
    groups = {}
    for r in rows:
        mk = str(r.get("marking") or "TANPA_MARKING").strip() or "TANPA_MARKING"
        groups.setdefault(mk, []).append(r)
    return groups

def _sanitize_excel_sheet(raw_name: str, existing_titles: list) -> str:
    bad_chars = set('\\/*?:[]"') | {"'"}
    clean = "".join("_" if c in bad_chars else c for c in str(raw_name or "PART")).strip(" ._")
    if not clean:
        clean = "PART"
    base = clean[:31]
    cand = base
    idx = 1
    while cand in existing_titles:
        sfx = f"_{idx}"
        cand = f"{base[:31 - len(sfx)]}{sfx}"
        idx += 1
    return cand

def fill_aql_excel_template(data: Dict[str, Any], out_xlsx_path: str):
    import copy as _pycopy
    rows = data.get("rows", [])
    split_lot = bool(data.get("split_lot", False))
    groups = _group_rows_by_marking(rows)
    if not split_lot or len(groups) <= 1:
        return _orig_fill_aql(data, out_xlsx_path)

    full_data = json.loads(json.dumps(data))
    full_data["split_lot"] = False
    _orig_fill_aql(full_data, out_xlsx_path)
    wb_main = openpyxl.load_workbook(out_xlsx_path)
    wb_main.active.title = "FULL_FORM"

    for mk, mk_rows in groups.items():
        sub_data = json.loads(json.dumps(data))
        sub_data["split_lot"] = False
        sub_data["rows"] = mk_rows
        sub_meta = sub_data.setdefault("metadata", {})
        sub_meta["marking"] = mk
        sub_meta["jumlah_sample"] = str(len(mk_rows))
        tmp_part = f"/tmp/part_{uuid.uuid4().hex[:8]}.xlsx"
        try:
            _orig_fill_aql(sub_data, tmp_part)
            wb_part = openpyxl.load_workbook(tmp_part)
            safe_title = _sanitize_excel_sheet(mk, wb_main.sheetnames)
            ws_new = wb_main.create_sheet(title=safe_title)
            ws_src = wb_part.active
            for col_letter, dim in ws_src.column_dimensions.items():
                if dim.width is not None:
                    ws_new.column_dimensions[col_letter].width = dim.width
            for row_idx, dim in ws_src.row_dimensions.items():
                if dim.height is not None:
                    ws_new.row_dimensions[row_idx].height = dim.height
            for row in ws_src.iter_rows():
                for cell in row:
                    nc = ws_new.cell(row=cell.row, column=cell.column, value=cell.value)
                    if cell.has_style:
                        try:
                            if cell.font: nc.font = _pycopy.copy(cell.font)
                            if cell.fill: nc.fill = _pycopy.copy(cell.fill)
                            if cell.border: nc.border = _pycopy.copy(cell.border)
                            if cell.alignment: nc.alignment = _pycopy.copy(cell.alignment)
                            nc.number_format = cell.number_format
                        except Exception:
                            pass
            for rng in list(ws_src.merged_cells.ranges):
                ws_new.merge_cells(str(rng))
            ws_new.page_setup.paperSize = ws_src.page_setup.paperSize
            ws_new.page_setup.orientation = ws_src.page_setup.orientation
            ws_new.sheet_properties.pageSetUpPr.fitToPage = True
            ws_new.page_setup.fitToWidth = 1
            ws_new.page_setup.fitToHeight = 0
        finally:
            if os.path.exists(tmp_part):
                os.remove(tmp_part)

    wb_main.save(out_xlsx_path)

def build_word_doc(data: Dict[str, Any], out_docx_path: str):
    rows = data.get("rows", [])
    split_lot = bool(data.get("split_lot", False))
    groups = _group_rows_by_marking(rows)
    if data.get("mode") != "aql" or not split_lot or len(groups) <= 1:
        return _orig_build_word(data, out_docx_path)

    doc = Document()
    for s in doc.sections:
        s.top_margin = s.bottom_margin = s.left_margin = s.right_margin = Cm(1.2)

    sections_to_render = [("BAGIAN 1: FULL FORM (GABUNGAN)", data.get("metadata", {}), rows)]
    for idx_m, (mk, mk_rows) in enumerate(groups.items(), 1):
        m_copy = dict(data.get("metadata", {}))
        m_copy["marking"] = mk
        m_copy["jumlah_sample"] = str(len(mk_rows))
        sections_to_render.append((f"BAGIAN 2.{idx_m}: CUT PER MARKING - {mk}", m_copy, mk_rows))

    for s_idx, (sec_title, meta, r_list) in enumerate(sections_to_render):
        if s_idx > 0:
            doc.add_page_break()
        p_top = doc.add_paragraph(sec_title)
        p_top.runs[0].bold = True
        p = doc.add_paragraph("FORMULIR INSPEKSI INGOT TIMAH (AQL) - FOR/MIN-OPS/114")
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.runs[0].bold = True
        doc.add_paragraph(f"Ketel: {meta.get('no_ketel','-')} | Tonnage: {meta.get('tonnage','-')} | Tgl: {meta.get('tanggal','-')} | Marking: {meta.get('marking','-')} | Brand: {meta.get('brand','-')} | Sample: {meta.get('jumlah_sample','-')}")
        hdr = ["Marking","Ingot ke","Berat (Kg)","PA (mm)","LA (mm)","Tinggi (mm)","PB (mm)","LB (mm)","Serial Number"]
        t = doc.add_table(rows=1, cols=9)
        t.style = "Table Grid"
        for i, h in enumerate(hdr):
            t.rows[0].cells[i].text = h
        for it in r_list:
            rc = t.add_row().cells
            vals = [it.get("marking",""),it.get("ingot_ke",""),it.get("berat",""),it.get("pa",""),it.get("la",""),it.get("tinggi",""),it.get("pb",""),it.get("lb",""),it.get("serial_number","")]
            for i, v in enumerate(vals):
                rc[i].text = str(v)

    doc.save(out_docx_path)

@app.post("/api/export/{fmt}")
async def export_document(fmt: str, payload: Dict[str, Any]):
    uid = uuid.uuid4().hex[:8]
    mode = payload.get("mode", "aql")
    if fmt == "excel":
        out = f"/tmp/gen_{uid}.xlsx"
        fill_aql_excel_template(payload, out) if mode == "aql" else build_general_excel(payload, out)
        return FileResponse(out, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename=f"GEN_{uid}.xlsx")
    elif fmt == "word":
        out = f"/tmp/gen_{uid}.docx"
        build_word_doc(payload, out)
        return FileResponse(out, media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", filename=f"GEN_{uid}.docx")
    elif fmt == "pdf":
        tmp_x, out_p = f"/tmp/gen_{uid}.xlsx", f"/tmp/gen_{uid}.pdf"
        fill_aql_excel_template(payload, tmp_x) if mode == "aql" else build_general_excel(payload, tmp_x)
        if shutil.which("libreoffice"):
            subprocess.run(["libreoffice", "--headless", "--convert-to", "pdf", "--outdir", "/tmp", tmp_x], check=False)
            if os.path.exists(out_p) and os.path.getsize(out_p) > 0:
                return FileResponse(out_p, media_type="application/pdf", filename=f"GEN_{uid}.pdf")
        raise HTTPException(status_code=500, detail="Gunakan Excel atau Word.")
    raise HTTPException(status_code=400, detail="Format salah")

@app.middleware("http")
async def _dc_and_nocache(request: Request, call_next):
    try:
        resp = await call_next(request)
        if request.url.path in ("/", "/index.html"):
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        if resp.status_code >= 400 and request.url.path not in ("/robots.txt", "/sitemap.xml"):
            send_dc(f"HTTP_{resp.status_code}", f"{request.method} {request.url.path}")
        return resp
    except Exception as _ex:
        import traceback
        send_dc("SERVER_CRASH", f"{request.method} {request.url.path}\n" + traceback.format_exc()[-1400:])
        raise

@app.post("/api/client_err")
async def _client_err(request: Request):
    try:
        d = await request.json()
        msg = d.get("msg", str(d))
    except Exception:
        msg = (await request.body()).decode("utf-8", errors="ignore")
    send_dc("CLIENT_LOG", msg)
    return {"ok": True}

@app.post("/api/prepare_download")
async def _prepare_download(request: Request):
    try:
        body = await request.json()
        fmt = str(body.get("fmt", "")).lower().strip()
        norm_map = {"xlsx": "excel", "excel": "excel", "docx": "word", "word": "word", "pdf": "pdf"}
        fmt_norm = norm_map.get(fmt, "excel")
        fname = os.path.basename(body.get("filename", "GEN_EXPORT.xlsx"))
        payload = body.get("payload", {})
        file_resp = await export_document(fmt_norm, payload)
        out_path = os.path.join("/tmp", fname)
        shutil.copyfile(file_resp.path, out_path)
        content = open(out_path, "rb").read()
        send_dc("PREPARE_DL_OK", f"File: {fname} ({len(content)} bytes)")
        return {"url": f"/api/download/{fname}", "filename": fname}
    except Exception as e:
        import traceback
        send_dc("PREPARE_DL_ERR", traceback.format_exc()[-1400:])
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/download/{fname}")
async def _download_file(fname: str):
    safe = os.path.basename(fname)
    path = os.path.join("/tmp", safe)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="File kedaluwarsa, klik unduh lagi.")
    return FileResponse(path, filename=safe, media_type="application/octet-stream")

@app.post("/api/form_download")
async def _form_download(request: Request):
    try:
        form = await request.form()
        fmt = str(form.get("fmt", "excel"))
        fname = os.path.basename(str(form.get("filename", "GEN_EXPORT.xlsx")))
        payload = json.loads(str(form.get("payload", "{}")))
        resp = await export_document(fmt, payload)
        resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
        send_dc("FORM_DL_OK", f"Berhasil unduh: {fname}")
        return resp
    except Exception as e:
        import traceback
        send_dc("FORM_DL_ERR", traceback.format_exc()[-1400:])
        raise HTTPException(status_code=500, detail=str(e))
