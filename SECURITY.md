# AegisTrace Security Notes

## Prototype vs production boundary

This release uses real ML-KEM-768 and ML-DSA-65 through `pqcrypto`, AES-256-GCM for document encryption, AES-KW for DEK wrapping, SHA3-256 commitments, and a hash-chained ledger with a 3-of-4 validator-signature quorum.

The current validator quorum is **logical**, not a distributed consensus network: all validator identities run on one machine. Production deployment must place validator services and their signing keys on separate air-gapped hosts and use a real permissioned DLT or equivalent consensus mechanism.

Recipient and validator private keys are encrypted at rest with an application vault key derived from `AEGISTTRACE_VAULT_PASSWORD`. This is a software vault boundary for the prototype. Production should replace the key-release path with TPM/HSM/smart-card hardware and prevent private-key export.

## Demo mode

The `/api/demo/bootstrap` endpoint enables an explicit demo-only vault password so the application can be started easily on a presentation laptop. Do not use demo mode for operational deployment.

## Artifact hygiene

The distributable project intentionally contains no generated `state/`, `work/`, or recipient private-key material. Fresh identities are provisioned locally at first run.

## Decryption transaction safety

The watermarked PDF is created in a `.pending` file before the signed event is committed to the ledger. The final output is atomically renamed only after the ledger commit succeeds. A failed watermark operation therefore does not create a committed attribution record.
