"""Local educational API. The original cryptography modules remain unchanged."""
import base64
import binascii
import json
import secrets
import time
from pathlib import Path
from threading import Lock
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI, HTTPException, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.hybrid_crypto import hybrid_cipher, kem_x25519, rsa_baseline

ROOT = Path(__file__).resolve().parents[1]
app = FastAPI(title="Encapsulate | Hybrid Cryptography", version="1.0.0")
Algorithm = Literal["x25519", "rsa_3072"]
# Demo-only, short-lived keys; never persisted or returned to the browser.
SESSIONS = {}
LOCK = Lock()
TTL = 1800


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value, expected=None):
    data = base64.b64decode(value, validate=True)
    if expected is not None and len(data) != expected:
        raise ValueError("Unexpected field length")
    return data


def elapsed(start):
    return round((time.perf_counter() - start) * 1000, 5)


def session(token):
    with LOCK:
        item = SESSIONS.get(token)
        if item and item[0] > time.monotonic():
            return item[1:]
        SESSIONS.pop(token, None)
    raise HTTPException(404, "Session expired. Generate a new recipient key.")


class KeyRequest(BaseModel):
    algorithm: Algorithm = "x25519"


class EncryptRequest(BaseModel):
    session_id: str = Field(max_length=100)
    plaintext: str = Field(max_length=32768)
    aad: str = Field(default="", max_length=2048)


class Packet(BaseModel):
    algorithm: Algorithm
    ephemeral_public: str | None = Field(default=None, max_length=100)
    salt: str | None = Field(default=None, max_length=100)
    encrypted_key: str | None = Field(default=None, max_length=600)
    nonce: str = Field(max_length=32)
    ciphertext: str = Field(max_length=180000)


class DecryptRequest(BaseModel):
    session_id: str = Field(max_length=100)
    packet: Packet
    aad: str = Field(default="", max_length=2048)
    tamper: bool = False


@app.middleware("http")
async def no_cache(request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/health")
def health():
    return {"status": "online"}


@app.post("/api/keys")
def keys(request: KeyRequest):
    start = time.perf_counter()
    if request.algorithm == "x25519":
        private, public = kem_x25519.generate_keypair()
        public_bytes = public
        encoding = "Raw / Base64"
    else:
        private, public = rsa_baseline.generate_keypair()
        public_bytes = public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        encoding = "DER / Base64"
    ms = elapsed(start)
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with LOCK:
        for key in list(SESSIONS):
            if SESSIONS[key][0] <= now:
                del SESSIONS[key]
        if len(SESSIONS) >= 64:
            SESSIONS.pop(next(iter(SESSIONS)))
        SESSIONS[token] = (now + TTL, request.algorithm, private, public)
    return {"session_id": token, "public_key": b64(public_bytes), "public_key_bytes": len(public_bytes), "encoding": encoding, "duration_ms": ms, "expires_in": TTL}


@app.delete("/api/keys/{token}", status_code=204)
def delete_key(token: str):
    with LOCK:
        SESSIONS.pop(token, None)
    return Response(status_code=204)


@app.post("/api/encrypt")
def encrypt(request: EncryptRequest):
    algorithm, private, public = session(request.session_id)
    message = request.plaintext.encode("utf-8")
    aad = request.aad.encode("utf-8") or None
    start = time.perf_counter()
    if algorithm == "x25519":
        ephemeral, salt, nonce, ciphertext = hybrid_cipher.encrypt_for_recipient(message, public, aad)
        fields = {"ephemeral_public": ephemeral, "salt": salt, "nonce": nonce, "ciphertext": ciphertext}
    else:
        encrypted_key, nonce, ciphertext = rsa_baseline.encrypt_for_recipient(message, public, aad)
        fields = {"encrypted_key": encrypted_key, "nonce": nonce, "ciphertext": ciphertext}
    ms = elapsed(start)
    sizes = {key: len(value) for key, value in fields.items()}
    return {"packet": {"algorithm": algorithm, **{key: b64(value) for key, value in fields.items()}}, "sizes": sizes, "plaintext_bytes": len(message), "packet_bytes": sum(sizes.values()), "duration_ms": ms}


@app.post("/api/decrypt")
def decrypt(request: DecryptRequest):
    algorithm, private, public = session(request.session_id)
    packet = request.packet
    if packet.algorithm != algorithm:
        raise HTTPException(400, "Packet and recipient algorithms do not match.")
    start = time.perf_counter()
    try:
        nonce = unb64(packet.nonce, 12)
        ciphertext = unb64(packet.ciphertext)
        if len(ciphertext) < 16:
            raise ValueError("Missing tag")
        if request.tamper:
            ciphertext = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        aad = request.aad.encode("utf-8") or None
        if algorithm == "x25519":
            if packet.ephemeral_public is None or packet.salt is None:
                raise ValueError("Missing X25519 fields")
            plaintext = hybrid_cipher.decrypt_from_sender(private, unb64(packet.ephemeral_public, 32), unb64(packet.salt, 16), nonce, ciphertext, aad)
        else:
            if packet.encrypted_key is None:
                raise ValueError("Missing RSA key")
            plaintext = rsa_baseline.decrypt_from_sender(private, unb64(packet.encrypted_key, 384), nonce, ciphertext, aad)
        return {"authenticated": True, "plaintext": plaintext.decode("utf-8"), "duration_ms": elapsed(start)}
    except (InvalidTag, ValueError, binascii.Error):
        return {"authenticated": False, "plaintext": None, "duration_ms": elapsed(start)}


@app.get("/api/benchmarks")
def benchmarks():
    return json.loads((ROOT / "benchmark_results" / "benchmark_results.json").read_text(encoding="utf-8"))


# After npm run build, FastAPI also serves the compiled React application.
DIST = ROOT / "frontend" / "dist"
if DIST.is_dir():
    app.mount("/", StaticFiles(directory=DIST, html=True), name="frontend")
else:
    @app.get("/")
    def root():
        return {"message": "API running. Start Vite at http://127.0.0.1:5173 or build the frontend.", "docs": "/docs"}
