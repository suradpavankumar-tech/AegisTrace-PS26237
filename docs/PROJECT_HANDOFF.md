# AegisTrace Upgrade Handoff

This build is the hardened prototype baseline for SIH PS 26237.

## Implemented
- Real ML-KEM-768 encapsulation/decapsulation.
- Real ML-DSA-65 sender, recipient and validator signatures.
- AES-256-GCM document encryption.
- AES-256 key wrapping (AES-KW) for the document encryption key.
- Unique per-session DCT/QIM watermark with redundancy and checksum.
- Recipient-signed decryption events with the recipient public signing key embedded in the signed evidence record.
- Hash-chained ledger with transaction commitment and 3-of-4 validator signature quorum.
- Stronger ledger verification: previous hash, transaction commitment, recipient signature, and validator quorum.
- Watermarked artifact is prepared before ledger commit and released only after successful commit.
- Encrypted private-key storage with an explicit offline vault password.
- Upload size limiting and cleanup on failed uploads.
- Clean distributable package with generated state and private runtime artifacts removed.

## Remaining production work
- Separate validator services onto independent air-gapped hosts and replace logical quorum with real distributed consensus / permissioned DLT.
- Replace software vault password with TPM/HSM/smart-card-backed key release.
- Improve watermark robustness for print/scan and heavy recompression while preserving searchable text where required.
- Add authentication/authorization suitable for the Navy operational environment.
