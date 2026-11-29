# 🛡️ AegisTrace — Hardened SIH PS 26237 Prototype

### *Cryptographic Attribution & Immutable Decryption Provenance for Multi-Recipient Encrypted Document Distribution*

[![Live Demo](https://img.shields.io/badge/Render-Live%20Demo-brightgreen?logo=render&logoColor=white)](https://aegistrace-ps26237.onrender.com)
[![API Documentation](https://img.shields.io/badge/Swagger%20UI-Interactive%20API-009688?logo=fastapi&logoColor=white)](https://aegistrace-ps26237.onrender.com/docs)
[![SIH Problem Statement](https://img.shields.io/badge/SIH-PS%2026237-orange?logo=target)](https://aegistrace-ps26237.onrender.com)
[![Post-Quantum Security](https://img.shields.io/badge/NIST%20PQC-FIPS%20203%20%2F%20204-blueviolet)](https://csrc.nist.gov/Projects/post-quantum-cryptography)
[![Python Version](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)](https://python.org)
[![Docker Container](https://img.shields.io/badge/Docker-Containerized-2496ED?logo=docker&logoColor=white)](https://docker.com)

---

> 🚀 **Live Production URL**: [https://aegistrace-ps26237.onrender.com](https://aegistrace-ps26237.onrender.com)  
> 📖 **Interactive Swagger Docs**: [https://aegistrace-ps26237.onrender.com/docs](https://aegistrace-ps26237.onrender.com/docs)  
> ⚡ **Demo Evaluation**: Click **"Initialize demo identities"** on the web UI to test zero-config post-quantum encryption and forensic tracking.

---

## 📌 Executive Summary

**AegisTrace** is an offline-first, post-quantum resilient cryptographic provenance engine engineered for **Smart India Hackathon (SIH) Problem Statement 26237**. 

It prevents untraceable document leaks and unauthorized distribution through four defensive pillars:
1. **Single-Ciphertext Multi-Recipient Encryption**: Encrypts PDF documents once with **AES-256-GCM** and wraps the symmetric key into quantum-resistant **ML-KEM-768** envelopes for each recipient.
2. **Just-In-Time Forensic Watermarking**: Injects recipient-unique invisible **DCT/QIM** watermarks during in-memory decapsulation.
3. **Cryptographic Non-Repudiation**: Mandates recipients to sign decryption records using post-quantum **ML-DSA-65** digital signatures.
4. **Immutable Audit Ledger**: Commits signed provenance records into a hash-chained ledger validated by a **3-of-4 validator quorum consensus**.

---

## 🔐 Cryptographic Architecture & Standards

| Layer / Mechanism | Primitive / Algorithm | Standard / Specification | Security Property |
| :--- | :--- | :--- | :--- |
| **Key Encapsulation (PQC)** | `ML-KEM-768` (Kyber) | NIST FIPS 203 | Quantum-resistant asymmetric key exchange |
| **Digital Signatures (PQC)**| `ML-DSA-65` (Dilithium)| NIST FIPS 204 | Quantum-resistant non-repudiation & attribution |
| **Document Encryption** | `AES-256-GCM` | NIST SP 800-38D | High-throughput authenticated data confidentiality |
| **Key Wrapping** | `AES-KW` (256-bit) | RFC 3394 / NIST SP 800-38F | Cryptographic session key wrapping |
| **Integrity & Commitments** | `SHA3-256` | NIST FIPS 202 | Ledger commitments & watermark payload verification |
| **Steganographic Watermark**| `DCT / QIM` | Frequency-Domain Steganography | Imperceptible forensic tracing with checksum bits |
| **Consensus Ledger** | Hash-Chained Block Quorum | Quorum (3-of-4) | Immutable chronological proof of decryption |

---

## 🎯 What is Cryptographically Implemented

- **ML-KEM-768** encapsulation/decapsulation through `pqcrypto`.
- **ML-DSA-65** sender, recipient and validator signatures through `pqcrypto`.
- **AES-256-GCM** for the document payload.
- **AES-256 key wrap (AES-KW)** for the document encryption key; the MVP no longer uses XOR wrapping.
- **SHA3-256** package hashes, watermark commitments and ledger commitments.
- **DCT/QIM** invisible PDF watermarking with repeated payload bits and checksum validation.
- **Recipient public signing key is carried in the signed evidence record**, allowing forensic verification without exporting or accessing the recipient's private key.
- **Hash-chained ledger + validator quorum** with independent verification of block hashes, transaction commitments, recipient signatures and validator signatures.

## Secure identity vault

Private KEM/signing keys are encrypted at rest using AES-GCM under a key derived from `AEGISTTRACE_VAULT_PASSWORD` with PBKDF2-HMAC-SHA256. This is a software-vault boundary for the prototype.

For operational deployment, replace the password-derived key source with a TPM/HSM/smart-card backed key-release mechanism and prevent private-key export.

### Demo mode

The web UI's **Initialize demo identities** endpoint enables an explicit demo-only vault password so the project can be demonstrated without manual environment setup. Never use demo mode for operational deployment.

For a non-demo run, set:

```text
AEGISTTRACE_VAULT_PASSWORD=<long-random-offline-secret>
```

See `.env.example` and `SECURITY.md`.

## Run locally

### Windows

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.server:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`.

### End-to-end test

```powershell
.\.venv\Scripts\python.exe tests\test_e2e.py
```

The test covers:

1. identity provisioning;
2. AES-256-GCM + ML-KEM-768 distribution;
3. independent Alice and Bob decryption;
4. distinct watermark commitments;
5. ML-DSA-65 recipient signing;
6. 3-of-4 validator quorum;
7. watermark extraction;
8. recipient attribution;
9. ledger verification.

## Workflow

```text
Sender
  │
  ├─ AES-256-GCM encrypt once
  │
  └─ ML-KEM-768 envelope per recipient
          │
          ▼
Recipient protected vault
          │
          ├─ ML-KEM-768 decapsulation
          ├─ decrypt in memory
          ├─ create unique session watermark
          ├─ render watermarked PDF to a pending artifact
          └─ ML-DSA-65 sign decryption evidence
                    │
                    ▼
          Validator quorum (3 / 4)
                    │
                    ▼
             Hash-chained ledger
                    │
                    ▼
             Final PDF released
                    │
                 LEAK
                    │
                    ▼
          Watermark extraction
                    │
                    ▼
       Evidence + signature verification
                    │
                    ▼
          Cryptographic attribution
```

## Prototype boundary

The four validators are currently **logical independent identities on one machine**. This demonstrates quorum signatures but is not a distributed consensus network. Production deployment must run validator services and their protected signing keys on separate air-gapped hosts and use a real permissioned DLT/consensus layer.

The MVP rasterises PDF pages at 144 DPI for watermarking. It is visually faithful but does not preserve searchable/selectable source text. Production work should add a text-preserving watermark path and stronger print/scan/recompression robustness.

## Artifact hygiene

Generated runtime state is intentionally excluded from the distributable source tree. Never commit `state/`, `work/`, private keys, vault secrets, or generated leaked/output documents.

## Testing on Windows

The E2E test is repeatable and does not destructively remove shared `state/` or `outputs/` directories. It uses a unique run namespace, which avoids Windows/OneDrive `WinError 5` failures caused by file locking or sync.

Run either:

```powershell
python tests\test_e2e.py
```

or:

```powershell
python -m pytest -q
```
