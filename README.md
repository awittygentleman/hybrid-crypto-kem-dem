# Encapsulate — Hybrid Cryptography Lab

A local educational web interface for the original hybrid KEM/DEM repository. The existing Python cryptographic modules, benchmarks and tests are retained unchanged. The new FastAPI adapter calls those modules; React is the presentation layer.

## Run on Windows (CMD)

Install Python 3.10+ and Node.js 20.19+ or 22+ (with npm). From the project root:

```cmd
py -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Open a second CMD in the project root:

```cmd
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173 in your browser. API reference: http://127.0.0.1:8000/docs. Vite proxies `/api` to FastAPI, avoiding cross-origin configuration.

On Linux/macOS use `python3 -m venv .venv` and `source .venv/bin/activate` instead.

## Single-server mode (after installing dependencies)

```cmd
cd frontend
npm install
npm run build
cd ..
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Restart FastAPI after building so it discovers the compiled frontend.

## Demo workflow

1. Choose X25519 + AES-GCM or RSA-3072 + AES-GCM.
2. Generate Bob's keys; the private key stays in server memory.
3. Enter Alice's plaintext and optional additional authenticated data (AAD), then encrypt.
4. Inspect the Base64 packet, copy or download its JSON, and decrypt with Bob's key.
5. Click Test tampering to flip a bit in a copy of the ciphertext. The original packet is unchanged and the authentication check rejects the modified one. Changing AAD after encryption also causes rejection.
6. Explore the benchmark and protocol tabs. Session timing is measured live on the backend; benchmark charts display the original recorded JSON, not new measurements.

## Architecture

```
frontend/             React + Vite, responsive interface
backend/main.py        FastAPI endpoints and temporary recipient sessions
src/hybrid_crypto/     Original cryptographic implementation (unchanged)
benchmarks/            Original benchmarking scripts
benchmark_results/     Original results and plots
tests/                 Original tests + web adapter integration tests
```

X25519 establishes a shared secret using an ephemeral sender key and Bob's recipient public key. HKDF-SHA256 derives a 32-byte AES key with a random salt. AES-256-GCM encrypts and authenticates the payload. The RSA-3072 baseline instead wraps a random AES key with RSA-OAEP-SHA256; it also encrypts the data with AES-GCM. Neither suite is post-quantum, and the original PQ stub is empty.

## Tests

```cmd
python -m pytest -q
python -m examples.demo_session
```

The API tests cover both algorithms, UTF-8 messages, incorrect AAD, ciphertext tampering, deleted sessions and benchmark access.

## Scope and security

For local teaching only. Both Alice and Bob are simulated on the same trusted backend; this is not end-to-end browser encryption or an authenticated messenger. The backend receives plaintext, and the recipient keys live in memory for up to 30 minutes (maximum 64 stored sessions, oldest evicted). No account authentication, TLS, production rate limiting or external public-key verification is provided. Do not expose the server publicly or enter real secrets. The GCM tag authenticates the data under the derived key, not Alice's identity. The downloaded packet is not a portable backup of Bob's private key and cannot be decrypted after that key is discarded. AAD must be retained separately if used.

## Git workflow

Copy the new and updated files into your existing fork clone, excluding `.git`, virtual environments and `node_modules`. Create a feature branch, review `git diff`, commit and push the branch to your fork. Then open a pull request to the original repository.
