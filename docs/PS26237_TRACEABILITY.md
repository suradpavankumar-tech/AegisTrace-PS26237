# PS 26237 Traceability — Upgraded Prototype

| Requirement | Upgraded prototype evidence | Boundary |
|---|---|---|
| Unique invisible watermark at decryption | Fresh random 128-bit session token + DCT/QIM embedding | PDF raster MVP |
| Recipient + session specificity | Token generated per successful decryption | Implemented |
| Visually identical / forensically distinct copies | Sub-perceptual luminance-domain watermark with 7x redundancy | Robustness work remains |
| Cryptographic recipient binding | ML-DSA-65 signature over canonical event record | Implemented |
| Recipient private key | Encrypted software vault | Replace with HSM/TPM/smartcard in production |
| NIST PQC | ML-KEM-768 + ML-DSA-65 via `pqcrypto` | Implemented in prototype |
| Immutable audit layer | Hash-chained ledger + 3-of-4 validator signatures | Single-host logical validators |
| No single administrator | Quorum evidence prevents one missing/tampered validator signature from validating a block | Real independent hosts/DLT remain |
| Leak attribution | Extract watermark commitment, locate record, verify recipient signature and ledger | Implemented |
| Verifiable proof | Evidence includes signed record, recipient public key, block hash, Merkle/transaction commitment and validator signatures | Implemented |
| Air-gapped deployment | Local-only FastAPI application and cryptographic libraries | No cloud dependency |

The design document identifies ML-KEM-768 / ML-DSA-65, permissioned DLT, HSM/smartcard key storage and air-gapped operation as the intended architecture. The upgraded prototype implements the PQC algorithms and strengthens the local evidence path while keeping real multi-host DLT and hardware-backed key storage as explicit production boundaries. fileciteturn0file0L83-L97
