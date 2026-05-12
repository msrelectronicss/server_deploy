#!/usr/bin/env python3
"""
RMAX License Server
© 2025 RMAX  ·  Todos los derechos reservados
"""

from flask import Flask, request, jsonify, abort
import json, os, secrets, hashlib, datetime
from pathlib import Path

app   = Flask(__name__)
PORT  = int(os.environ.get("PORT", 5000))

API_TOKEN   = os.environ.get("RMAX_API_TOKEN",   "CAMBIA_ESTE_TOKEN_API")
ADMIN_TOKEN = os.environ.get("RMAX_ADMIN_TOKEN", "CAMBIA_ESTE_TOKEN_ADMIN")
KEYS_FILE   = Path(os.environ.get("RMAX_KEYS_FILE", "rmax_keys.json"))

def _load() -> dict:
    try:
        return json.loads(KEYS_FILE.read_text(encoding="utf-8"))
    except:
        return {}

def _save(d: dict):
    KEYS_FILE.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")

def _kh(key: str) -> str:
    return hashlib.sha256(key.upper().strip().encode()).hexdigest()

def _now() -> str:
    return datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

def _require_api(req):
    if req.headers.get("X-RMAX-Token") != API_TOKEN:
        abort(403)

def _require_admin(req):
    if req.headers.get("X-RMAX-Admin") != ADMIN_TOKEN:
        abort(403)

@app.route("/api/ping", methods=["GET"])
def ping():
    keys = _load()
    used = sum(1 for v in keys.values() if v.get("used"))
    return jsonify({"status": "ok", "total_keys": len(keys),
                    "used_keys": used, "free_keys": len(keys) - used,
                    "server": "RMAX License Server", "version": "2.0"})

@app.route("/api/validate", methods=["POST"])
def validate():
    _require_api(request)
    data = request.get_json(silent=True) or {}
    key  = str(data.get("key", "")).upper().strip()
    if not key:
        return jsonify({"valid": False, "reason": "empty_key"}), 400
    keys = _load()
    kh   = _kh(key)
    if kh not in keys:
        return jsonify({"valid": False, "reason": "invalid_key"})
    entry = keys[kh]
    return jsonify({"valid": True, "used": entry.get("used", False),
                    "used_at": entry.get("used_at"), "note": entry.get("note", "")})

@app.route("/api/activate", methods=["POST"])
def activate():
    _require_api(request)
    data = request.get_json(silent=True) or {}
    key  = str(data.get("key", "")).upper().strip()
    keys = _load()
    kh   = _kh(key)
    if kh not in keys:
        return jsonify({"success": False, "reason": "invalid_key"})
    if keys[kh].get("used"):
        return jsonify({"success": False, "reason": "already_used"})
    keys[kh]["used"]    = True
    keys[kh]["used_at"] = _now()
    _save(keys)
    return jsonify({"success": True})

@app.route("/api/generate", methods=["POST"])
def generate():
    _require_admin(request)
    data = request.get_json(silent=True) or {}
    raw = secrets.token_bytes(12).hex().upper()
    key = f"RMAX-{raw[0:6]}-{raw[6:12]}-{raw[12:18]}-{raw[18:24]}"
    kh  = _kh(key)
    keys = _load()
    if kh in keys:
        raw = secrets.token_bytes(12).hex().upper()
        key = f"RMAX-{raw[0:6]}-{raw[6:12]}-{raw[12:18]}-{raw[18:24]}"
        kh  = _kh(key)
    keys[kh] = {"used": False, "created": _now(), "note": str(data.get("note", ""))}
    _save(keys)
    return jsonify({"key": key, "note": keys[kh]["note"]})

@app.route("/api/revoke", methods=["POST"])
def revoke():
    _require_admin(request)
    data = request.get_json(silent=True) or {}
    key  = str(data.get("key", "")).upper().strip()
    keys = _load()
    kh   = _kh(key)
    if kh not in keys:
        return jsonify({"success": False, "reason": "not_found"})
    keys[kh]["used"]    = True
    keys[kh]["used_at"] = _now()
    keys[kh]["revoked"] = True
    _save(keys)
    return jsonify({"success": True})

@app.route("/api/list", methods=["GET"])
def list_keys():
    _require_admin(request)
    keys  = _load()
    items = []
    for kh, v in keys.items():
        items.append({"hash": kh[:16] + "...", "used": v.get("used", False),
                      "created": v.get("created"), "used_at": v.get("used_at"),
                      "note": v.get("note", ""), "revoked": v.get("revoked", False)})
    items.sort(key=lambda x: x.get("created") or "", reverse=True)
    return jsonify({"count": len(items), "keys": items})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=False)
