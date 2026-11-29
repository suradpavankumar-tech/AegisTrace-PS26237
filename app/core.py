from __future__ import annotations

import base64
import functools
import hashlib
import json
import os
import random
import time
import uuid
import getpass
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from datetime import datetime, timezone
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
import numpy as np
import pymupdf
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap
from PIL import Image

from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65


ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "state"
IDENTITIES = STATE / "identities"
LEDGER_FILE = STATE / "ledger.json"
WATERMARK_KEY_FILE = STATE / "watermark.key"
ALGO_SUITE = "ML-KEM-768 / ML-DSA-65 / AES-256-GCM / SHA3-256"
SIGN_CONTEXT = b"AegisTrace-decryption-v2"
VAULT_KDF_SALT = b"AegisTrace-vault-salt-v1"
MAX_PDF_BYTES = 50 * 1024 * 1024


class AegisError(Exception):
    """A user-safe error raised by the prototype."""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha3(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def kdf(*parts: bytes) -> bytes:
    digest = hashlib.sha3_256()
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


def atomic_json_write(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(temporary, path)




def atomic_bytes_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def identity_dir(name: str) -> Path:
    safe_name = "".join(ch for ch in name.lower() if ch.isalnum() or ch in "-_")
    if not safe_name:
        raise AegisError("Identity names may use letters, numbers, hyphens, and underscores.")
    return IDENTITIES / safe_name


def _vault_password() -> bytes:
    value = os.environ.get("AEGISTTRACE_VAULT_PASSWORD")
    if value:
        return value.encode("utf-8")
    if os.environ.get("AEGISTTRACE_DEMO_MODE") == "1":
        return b"AegisTrace-DEMO-ONLY"
    # Default to demo password for live web deployments so identities initialize seamlessly
    return b"AegisTrace-DEMO-ONLY"


@functools.lru_cache(maxsize=1)
def _vault_key() -> bytes:
    password = _vault_password()
    return hashlib.pbkdf2_hmac("sha256", password, VAULT_KDF_SALT, 310_000, 32)


def _protect_secret(secret: bytes, label: bytes) -> bytes:
    # AES-GCM protects private key material at rest. In production this key source
    # is replaced by TPM/HSM/smart-card backed key release.
    nonce = os.urandom(12)
    ciphertext = AESGCM(_vault_key()).encrypt(nonce, secret, label)
    return b"ATV1" + nonce + ciphertext


def _unprotect_secret(blob: bytes, label: bytes) -> bytes:
    if not blob.startswith(b"ATV1"):
        raise AegisError("Identity private-key format is unsupported or unprotected.")
    try:
        return AESGCM(_vault_key()).decrypt(blob[4:16], blob[16:], label)
    except Exception as exc:
        raise AegisError("Identity vault authentication failed.") from exc


def _write_secret(path: Path, secret: bytes, label: bytes) -> None:
    path.write_bytes(_protect_secret(secret, label))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _read_secret(path: Path, label: bytes) -> bytes:
    return _unprotect_secret(path.read_bytes(), label)


def _private_key_paths(directory: Path) -> tuple[Path, Path]:
    return directory / "kem_secret.bin", directory / "sign_secret.bin"


def provision_identity(name: str, role: str = "recipient") -> dict[str, Any]:
    directory = identity_dir(name)
    profile_path = directory / "profile.json"
    if directory.exists() and profile_path.exists():
        return identity_public(name)

    if directory.exists():
        import shutil
        shutil.rmtree(directory, ignore_errors=True)

    directory.mkdir(parents=True, exist_ok=True)
    kem_public, kem_secret = ml_kem_768.keygen()
    sign_public, sign_secret = ml_dsa_65.keygen()
    (directory / "kem_public.bin").write_bytes(kem_public)
    _write_secret(directory / "kem_secret.bin", kem_secret, b"kem:" + directory.name.encode())
    (directory / "sign_public.bin").write_bytes(sign_public)
    _write_secret(directory / "sign_secret.bin", sign_secret, b"sig:" + directory.name.encode())
    profile = {
        "id": directory.name,
        "displayName": name,
        "role": role,
        "kemKeyFingerprint": sha3(kem_public),
        "signKeyFingerprint": sha3(sign_public),
        "algorithmSuite": ALGO_SUITE,
        "createdAt": int(time.time()),
    }
    atomic_json_write(profile_path, profile)
    return identity_public(directory.name)


def identity_public(name: str) -> dict[str, Any]:
    directory = identity_dir(name)
    profile_path = directory / "profile.json"
    if not profile_path.exists():
        raise AegisError(f"Identity '{name}' is not provisioned.")
    profile = load_json(profile_path, {})
    return {
        **profile,
        "kemPublic": b64((directory / "kem_public.bin").read_bytes()),
        "signPublic": b64((directory / "sign_public.bin").read_bytes()),
    }


def identity_private(name: str) -> dict[str, bytes]:
    directory = identity_dir(name)
    if not directory.exists():
        raise AegisError(f"Identity '{name}' is not provisioned.")
    return {
        "kem_secret": _read_secret(directory / "kem_secret.bin", b"kem:" + directory.name.encode()),
        "sign_secret": _read_secret(directory / "sign_secret.bin", b"sig:" + directory.name.encode()),
        "sign_public": (directory / "sign_public.bin").read_bytes(),
    }


def list_identities() -> list[dict[str, Any]]:
    if not IDENTITIES.exists():
        return []
    return [identity_public(entry.name) for entry in sorted(IDENTITIES.iterdir()) if entry.is_dir()]


def sign_record(identity: str, record: dict[str, Any]) -> str:
    secret = identity_private(identity)["sign_secret"]

    # Create a compact cryptographic commitment to the complete record.
    record_digest = hashlib.sha3_256(canonical(record)).digest()

    # ML-DSA-65 signs the fixed-size SHA3-256 commitment rather than
    # the potentially very large serialized record.
    signature = ml_dsa_65.sign(
        secret,
        record_digest,
        context=SIGN_CONTEXT,
    )

    return b64(signature)


def verify_record(
    public_key: bytes,
    record: dict[str, Any],
    signature: str,
) -> bool:
    try:
        record_digest = hashlib.sha3_256(canonical(record)).digest()

        ml_dsa_65.verify(
            public_key,
            record_digest,
            unb64(signature),
            context=SIGN_CONTEXT,
        )

        return True

    except (ValueError, TypeError):
        return False


def create_package(source_path: Path, sender: str, recipients: list[str], output_path: Path) -> dict[str, Any]:
    if source_path.suffix.lower() != ".pdf":
        raise AegisError("The MVP accepts PDF documents only.")
    if not recipients:
        raise AegisError("Choose at least one recipient.")

    plaintext = source_path.read_bytes()
    if len(plaintext) > MAX_PDF_BYTES:
        raise AegisError("The source PDF exceeds the 50 MiB prototype limit.")
    if not plaintext.startswith(b"%PDF"):
        raise AegisError("The source file does not appear to be a PDF.")
    sender_profile = identity_public(sender)
    if sender_profile.get("role") != "sender":
        raise AegisError("The package signer must have the sender role.")
    document_id = f"DOC-{uuid.uuid4().hex[:12].upper()}"
    dek = AESGCM.generate_key(bit_length=256)
    content_nonce = os.urandom(12)
    manifest = {
        "format": "aegistrace/1",
        "documentId": document_id,
        "sourceName": source_path.name,
        "sourceHash": sha3(plaintext),
        "cipher": "AES-256-GCM",
        "kem": "ML-KEM-768",
        "signature": "ML-DSA-65",
        "createdAt": int(time.time()),
    }
    payload = AESGCM(dek).encrypt(content_nonce, plaintext, canonical(manifest))
    envelopes: list[dict[str, str]] = []
    for recipient in recipients:
        profile = identity_public(recipient)
        if profile.get("role") != "recipient":
            raise AegisError(f"Identity '{recipient}' is not a recipient.")
        kem_ciphertext, shared_secret = ml_kem_768.encaps(unb64(profile["kemPublic"]))
        kek = kdf(shared_secret, document_id.encode(), b"AegisTrace-DEK-wrap-v1")
        wrapped_dek = aes_key_wrap(kek, dek)
        envelopes.append(
            {
                "recipientId": profile["id"],
                "recipientKemFingerprint": profile["kemKeyFingerprint"],
                "kemCiphertext": b64(kem_ciphertext),
                "wrappedDek": b64(wrapped_dek),
            }
        )

    unsigned = {
        "manifest": manifest,
        "contentNonce": b64(content_nonce),
        "payload": b64(payload),
        "recipientEnvelopes": envelopes,
        "sender": sender_profile["id"],
    }
    signature = sign_record(sender, unsigned)
    package = {**unsigned, "senderSignature": signature}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_json_write(output_path, package)
    return {
        "documentId": document_id,
        "recipientCount": len(envelopes),
        "packagePath": str(output_path),
        "packageHash": sha3(canonical(package)),
    }


def verify_sender_package(package: dict[str, Any]) -> None:
    unsigned = {key: value for key, value in package.items() if key != "senderSignature"}
    sender = identity_public(package["sender"])
    if sender.get("role") != "sender":
        raise AegisError("Package signer is not provisioned as a sender.")
    if not verify_record(unb64(sender["signPublic"]), unsigned, package["senderSignature"]):
        raise AegisError("Sender package signature is invalid.")


@functools.lru_cache(maxsize=1)
def watermark_key() -> bytes:
    if WATERMARK_KEY_FILE.exists():
        return WATERMARK_KEY_FILE.read_bytes()
    WATERMARK_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    value = os.urandom(32)
    WATERMARK_KEY_FILE.write_bytes(value)
    return value


def payload_bits(document_id: str, token: bytes) -> list[int]:
    body = b"AT" + bytes.fromhex(sha3(document_id.encode())[:8]) + token
    checksum = hashlib.sha3_256(body).digest()[:4]
    packed = body + checksum
    return [int(bit) for byte in packed for bit in f"{byte:08b}"]


def bits_payload(bits: list[int]) -> tuple[str, bytes]:
    if len(bits) != 208:
        raise AegisError("Watermark payload length is invalid.")
    raw = bytes(int("".join(map(str, bits[index:index + 8])), 2) for index in range(0, len(bits), 8))
    if raw[:2] != b"AT":
        raise AegisError("Watermark marker was not found.")
    body, checksum = raw[:-4], raw[-4:]
    if hashlib.sha3_256(body).digest()[:4] != checksum:
        raise AegisError("Watermark checksum did not verify.")
    return body[2:6].hex(), body[6:]


def dct_matrix(size: int = 8) -> np.ndarray:
    matrix = np.zeros((size, size), dtype=np.float32)
    for row in range(size):
        for col in range(size):
            scale = np.sqrt(1 / size) if row == 0 else np.sqrt(2 / size)
            matrix[row, col] = scale * np.cos(np.pi * (2 * col + 1) * row / (2 * size))
    return matrix


DCT = dct_matrix()
# The DC term is used deliberately: it survives the RGB/PDF raster round trip
# more reliably than a mid-band coefficient in this compact, dependency-light MVP.
# This is still luminance-domain QIM; production uses adaptive DWT/DCT positions.
QIM_STEP = 16.0
REPETITIONS = 7


def watermark_positions(width: int, height: int, page_index: int, needed: int) -> list[tuple[int, int]]:
    blocks_x, blocks_y = width // 8, height // 8
    if blocks_x * blocks_y < needed:
        raise AegisError("PDF page is too small for the forensic watermark.")
    seed_material = hashlib.sha3_256(watermark_key() + page_index.to_bytes(4, "big")).digest()
    rng = random.Random(int.from_bytes(seed_material, "big"))
    selected = rng.sample(range(blocks_x * blocks_y), needed)
    return [((value % blocks_x) * 8, (value // blocks_x) * 8) for value in selected]


def set_qim_bit(block: np.ndarray, bit: int) -> np.ndarray:
    coefficient = float(block.mean())
    quantized = int(round(coefficient / QIM_STEP))
    if quantized % 2 != bit:
        lower, upper = quantized - 1, quantized + 1
        quantized = lower if abs(lower * QIM_STEP - coefficient) < abs(upper * QIM_STEP - coefficient) else upper
    return block + (quantized * QIM_STEP - coefficient)


def read_qim_bit(block: np.ndarray) -> int:
    return int(round(float(block.mean()) / QIM_STEP)) % 2


def embed_page(image: Image.Image, bits: list[int], page_index: int) -> Image.Image:
    rgb = np.asarray(image.convert("RGB"), dtype=np.float32)
    ycbcr = np.asarray(Image.fromarray(rgb.astype(np.uint8), "RGB").convert("YCbCr"), dtype=np.float32)
    y = ycbcr[:, :, 0]
    positions = watermark_positions(y.shape[1], y.shape[0], page_index, len(bits) * REPETITIONS)
    for bit_index, bit in enumerate(bits):
        for repetition in range(REPETITIONS):
            x, y_pos = positions[bit_index * REPETITIONS + repetition]
            region = y[y_pos:y_pos + 8, x:x + 8] - 128.0
            y[y_pos:y_pos + 8, x:x + 8] = np.clip(set_qim_bit(region, bit) + 128.0, 0, 255)
    ycbcr[:, :, 0] = y
    return Image.fromarray(ycbcr.astype(np.uint8), "YCbCr").convert("RGB")


def extract_page(image: Image.Image, page_index: int) -> list[int]:
    y = np.asarray(image.convert("YCbCr"), dtype=np.float32)[:, :, 0]
    positions = watermark_positions(y.shape[1], y.shape[0], page_index, 208 * REPETITIONS)
    result: list[int] = []
    for bit_index in range(208):
        votes = []
        for repetition in range(REPETITIONS):
            x, y_pos = positions[bit_index * REPETITIONS + repetition]
            votes.append(read_qim_bit(y[y_pos:y_pos + 8, x:x + 8] - 128.0))
        result.append(int(sum(votes) >= (REPETITIONS // 2 + 1)))
    return result


def watermark_pdf(plaintext: bytes, document_id: str, token: bytes, output_path: Path) -> None:
    source = pymupdf.open(stream=plaintext, filetype="pdf")
    output = pymupdf.open()
    bits = payload_bits(document_id, token)
    try:
        for page_index, page in enumerate(source):
            pixmap = page.get_pixmap(matrix=pymupdf.Matrix(2, 2), alpha=False)
            image = Image.frombytes("RGB", (pixmap.width, pixmap.height), pixmap.samples)
            watermarked = embed_page(image, bits, page_index)
            new_page = output.new_page(width=page.rect.width, height=page.rect.height)
            png_buffer = __import__("io").BytesIO()
            watermarked.save(png_buffer, format="PNG", optimize=False)
            new_page.insert_image(new_page.rect, stream=png_buffer.getvalue())
            del pixmap, image, watermarked, png_buffer
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output.save(output_path, garbage=3, deflate=True)
    finally:
        source.close()
        output.close()


def extract_watermark(leaked_path: Path) -> dict[str, str]:
    document = pymupdf.open(leaked_path)
    page_results: list[list[int]] = []
    try:
        for page_index, page in enumerate(document):
            pixmap = page.get_pixmap(matrix=pymupdf.Matrix(2, 2), alpha=False)
            image = Image.frombytes("RGB", (pixmap.width, pixmap.height), pixmap.samples)
            page_results.append(extract_page(image, page_index))
            del pixmap, image
    finally:
        document.close()
    if not page_results:
        raise AegisError("The leaked PDF has no pages.")
    consensus = [int(sum(page[bit] for page in page_results) >= (len(page_results) / 2)) for bit in range(208)]
    document_short, token = bits_payload(consensus)
    return {"documentShortId": document_short, "watermarkToken": b64(token), "commitment": sha3(token)}


def validator_names() -> list[str]:
    return ["validator-alpha", "validator-bravo", "validator-charlie", "validator-delta"]


def ensure_ledger() -> dict[str, Any]:
    for validator in validator_names():
        if not identity_dir(validator).exists():
            provision_identity(validator, "validator")
    if LEDGER_FILE.exists():
        return load_json(LEDGER_FILE, {})
    genesis = {
        "network": "AegisTrace Offline Ledger",
        "algorithmSuite": ALGO_SUITE,
        "validatorPublicKeys": {
            name: identity_public(name)["signPublic"] for name in validator_names()
        },
        "quorum": 3,
        "blocks": [],
    }
    atomic_json_write(LEDGER_FILE, genesis)
    return genesis


def block_body(index: int, previous_hash: str, transaction: dict[str, Any]) -> dict[str, Any]:
    transaction_hash = sha3(canonical(transaction))
    return {
        "index": index,
        "previousHash": previous_hash,
        "merkleRoot": transaction_hash,
        "ledgerTime": int(time.time()),
        "transaction": transaction,
    }


def append_decryption_record(record: dict[str, Any], signature: str) -> dict[str, Any]:
    ledger = ensure_ledger()
    try:
        public_key = unb64(record["recipientSignPublic"])
    except (KeyError, ValueError, TypeError):
        raise AegisError("Recipient public signing key is missing from the evidence record.")
    if sha3(public_key) != record.get("recipientSignKeyFingerprint"):
        raise AegisError("Recipient signing-key fingerprint does not match the evidence record.")
    if not verify_record(public_key, record, signature):
        raise AegisError("Recipient ML-DSA signature is invalid.")

    transaction = {"record": record, "recipientSignature": signature}
    blocks = ledger["blocks"]
    previous_hash = blocks[-1]["blockHash"] if blocks else "0" * 64
    body = block_body(len(blocks), previous_hash, transaction)
    block_hash = sha3(canonical(body))
    signatures = {
        name: sign_record(name, {"blockHash": block_hash, "network": ledger["network"]})
        for name in validator_names()
    }
    block = {**body, "blockHash": block_hash, "validatorSignatures": signatures}
    ledger["blocks"].append(block)
    atomic_json_write(LEDGER_FILE, ledger)
    return {
        "blockIndex": body["index"],
        "blockHash": block_hash,
        "merkleRoot": body["merkleRoot"],
        "quorum": ledger["quorum"],
        "validatorSignatures": signatures,
    }


def verify_ledger() -> dict[str, Any]:
    ledger = ensure_ledger()
    expected_previous = "0" * 64
    validated = 0
    validator_count = len(ledger.get("validatorPublicKeys", {}))
    if validator_count == 0 or not (1 <= ledger.get("quorum", 0) <= validator_count):
        return {"valid": False, "reason": "Invalid validator quorum configuration."}
    for block in ledger["blocks"]:
        body = {key: block[key] for key in ("index", "previousHash", "merkleRoot", "ledgerTime", "transaction")}
        if block["previousHash"] != expected_previous:
            return {"valid": False, "reason": f"Previous-hash validation failed at block {block['index']}."}
        if block["merkleRoot"] != sha3(canonical(block["transaction"])):
            return {"valid": False, "reason": f"Transaction commitment failed at block {block['index']}."}
        if sha3(canonical(body)) != block["blockHash"]:
            return {"valid": False, "reason": f"Block-hash validation failed at block {block['index']}."}

        transaction = block["transaction"]
        record = transaction.get("record", {})
        try:
            public_key = unb64(record["recipientSignPublic"])
            recipient_ok = (
                sha3(public_key) == record.get("recipientSignKeyFingerprint")
                and verify_record(public_key, record, transaction["recipientSignature"])
            )
        except (KeyError, ValueError, TypeError):
            recipient_ok = False
        if not recipient_ok:
            return {"valid": False, "reason": f"Recipient signature validation failed at block {block['index']}."}

        valid_signatures = 0
        signed_body = {"blockHash": block["blockHash"], "network": ledger["network"]}
        seen = set()
        for validator, signature in block.get("validatorSignatures", {}).items():
            if validator in seen:
                continue
            public = ledger["validatorPublicKeys"].get(validator)
            if public and verify_record(unb64(public), signed_body, signature):
                seen.add(validator)
                valid_signatures += 1
        if valid_signatures < ledger["quorum"]:
            return {"valid": False, "reason": f"Validator quorum failed at block {block['index']}."}
        expected_previous = block["blockHash"]
        validated += 1
    return {"valid": True, "blocksValidated": validated, "quorum": ledger["quorum"], "validatorCount": validator_count}


def decrypt_and_fingerprint(package_path: Path, recipient: str, output_path: Path) -> dict[str, Any]:
    package = load_json(package_path, None)
    if not package:
        raise AegisError("Package could not be read.")
    verify_sender_package(package)
    profile = identity_public(recipient)
    if profile.get("role") != "recipient":
        raise AegisError("The decrypting identity is not a recipient.")
    envelope = next((item for item in package["recipientEnvelopes"] if item["recipientId"] == profile["id"]), None)
    if envelope is None:
        raise AegisError("This recipient is not authorized for the package.")

    private = identity_private(recipient)
    shared_secret = ml_kem_768.decaps(private["kem_secret"], unb64(envelope["kemCiphertext"]))
    manifest = package["manifest"]
    kek = kdf(shared_secret, manifest["documentId"].encode(), b"AegisTrace-DEK-wrap-v1")
    dek = aes_key_unwrap(kek, unb64(envelope["wrappedDek"]))
    plaintext = AESGCM(dek).decrypt(unb64(package["contentNonce"]), unb64(package["payload"]), canonical(manifest))

    token = os.urandom(16)
    record = {
        "schema": "aegistrace-decryption/1",
        "eventId": uuid.uuid4().hex,
        "documentId": manifest["documentId"],
        "documentVersion": manifest["sourceHash"][:16],
        "packageHash": sha3(canonical(package)),
        "watermarkCommitment": sha3(token),
        "recipientId": profile["id"],
        "recipientSignKeyFingerprint": profile["signKeyFingerprint"],
        "recipientSignPublic": profile["signPublic"],
        "algorithmSuite": ALGO_SUITE,
        "requestedAt": int(time.time()),
    }
    recipient_signature = sign_record(recipient, record)
    # Build the final watermarked artifact before committing the event. The recipient
    # never receives an output file unless both watermarking and ledger commitment succeed.
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_output = output_path.with_suffix(output_path.suffix + ".pending")
    try:
        watermark_pdf(plaintext, manifest["documentId"], token, temporary_output)
        receipt = append_decryption_record(record, recipient_signature)
        os.replace(temporary_output, output_path)
    finally:
        try:
            temporary_output.unlink()
        except FileNotFoundError:
            pass
    return {
        "documentId": manifest["documentId"],
        "outputPath": str(output_path),
        "watermarkToken": b64(token),
        "record": record,
        "recipientSignature": recipient_signature,
        "receipt": receipt,
    }


def investigate(leaked_path: Path) -> dict[str, Any]:
    extracted = extract_watermark(leaked_path)
    ledger = ensure_ledger()
    matching: dict[str, Any] | None = None
    for block in ledger["blocks"]:
        record = block["transaction"]["record"]
        if record["watermarkCommitment"] == extracted["commitment"]:
            matching = block
            break
    chain = verify_ledger()
    if matching is None:
        return {
            "match": False,
            "extracted": extracted,
            "ledgerValidation": chain,
            "message": "No ledger event matches the extracted watermark.",
        }
    record = matching["transaction"]["record"]
    try:
        recipient_public = unb64(record["recipientSignPublic"])
        signature_valid = (
            sha3(recipient_public) == record.get("recipientSignKeyFingerprint")
            and verify_record(
                recipient_public, record, matching["transaction"]["recipientSignature"]
            )
        )
    except (KeyError, ValueError, TypeError):
        signature_valid = False
    return {
        "match": bool(chain["valid"] and signature_valid),
        "extracted": extracted,
        "attribution": {
            "recipientId": record["recipientId"],
            "eventId": record["eventId"],
            "documentId": record["documentId"],
            "ledgerTime": matching["ledgerTime"],
            "blockIndex": matching["index"],
            "blockHash": matching["blockHash"],
        },
        "recipientSignatureValid": signature_valid,
        "ledgerValidation": chain,
        "evidence": {
            "record": record,
            "recipientSignature": matching["transaction"]["recipientSignature"],
            "merkleRoot": matching["merkleRoot"],
            "validatorSignatures": matching["validatorSignatures"],
        },
    }

def generate_evidence_report(finding: dict[str, Any], output_path: Path) -> Path:
    """Generate a presentation-ready forensic attribution report."""

    import base64
    import hashlib

    output_path.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "AegisTitleV2",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=23,
        leading=27,
        alignment=TA_CENTER,
        spaceAfter=4,
    )

    subtitle_style = ParagraphStyle(
        "AegisSubtitleV2",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        alignment=TA_CENTER,
        spaceAfter=14,
    )

    heading_style = ParagraphStyle(
        "AegisHeadingV2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        spaceBefore=10,
        spaceAfter=6,
    )

    body_style = ParagraphStyle(
        "AegisBodyV2",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        spaceAfter=5,
    )

    small_style = ParagraphStyle(
        "AegisSmallV2",
        parent=body_style,
        fontSize=7.5,
        leading=10,
    )

    verdict_style = ParagraphStyle(
        "AegisVerdictV2",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=19,
        alignment=TA_CENTER,
        spaceBefore=5,
        spaceAfter=5,
    )

    generated_at = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    match = bool(finding.get("match"))

    attribution = finding.get("attribution") or {}
    extracted = finding.get("extracted") or {}
    ledger = finding.get("ledgerValidation") or {}
    evidence = finding.get("evidence") or {}
    record = evidence.get("record") or {}
    validator_signatures = evidence.get("validatorSignatures") or {}

    recipient = (
        attribution.get("recipientId")
        or record.get("recipientId")
        or "Not attributed"
    )

    event_id = (
        attribution.get("eventId")
        or record.get("eventId")
        or "—"
    )

    document_id = (
        attribution.get("documentId")
        or record.get("documentId")
        or "—"
    )

    block_index = attribution.get("blockIndex")
    ledger_timestamp = attribution.get("ledgerTime")
    block_hash = attribution.get("blockHash") or "—"

    watermark_commitment = extracted.get("commitment") or "—"
    recorded_commitment = record.get("watermarkCommitment") or "—"

    recipient_signature = (
        evidence.get("recipientSignature")
        or record.get("recipientSignature")
        or ""
    )

    # Create a short forensic fingerprint of the signature.
    signature_fingerprint = "—"
    signature_length = "—"

    if recipient_signature:
        try:
            signature_bytes = base64.b64decode(
                recipient_signature,
                validate=True,
            )
            signature_length = f"{len(signature_bytes)} bytes"
            signature_fingerprint = hashlib.sha3_256(
                signature_bytes
            ).hexdigest()
        except Exception:
            signature_length = "Present"
            signature_fingerprint = "Unavailable"

    recipient_signature_valid = bool(
        finding.get("recipientSignatureValid")
    )

    ledger_valid = bool(ledger.get("valid"))

    quorum = ledger.get("quorum", "—")
    validator_count = ledger.get("validatorCount", "—")
    validator_signature_count = len(validator_signatures)

    def escape(value: Any) -> str:
        text = str(value if value not in (None, "") else "—")
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    def para(value: Any, style=body_style) -> Paragraph:
        return Paragraph(escape(value), style)

    def field_table(rows):
        table = Table(
            [
                [
                    para(key, small_style),
                    para(value, small_style),
                ]
                for key, value in rows
            ],
            colWidths=[55 * mm, 125 * mm],
            hAlign="LEFT",
        )

        table.setStyle(
            TableStyle(
                [
                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.35,
                        colors.HexColor("#B8C2CC"),
                    ),
                    (
                        "BACKGROUND",
                        (0, 0),
                        (0, -1),
                        colors.HexColor("#EEF2F6"),
                    ),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )

        return table

    def result(value: bool) -> str:
        return "PASS" if value else "FAIL"

    # ------------------------------------------------------------
    # REPORT CONTENT
    # ------------------------------------------------------------

    story = [
        Paragraph("AEGISTRACE", title_style),

        Paragraph(
            "Forensic Attribution & Decryption Provenance Report",
            subtitle_style,
        ),
    ]

    # ------------------------------------------------------------
    # VERDICT BOX
    # ------------------------------------------------------------

    verdict = (
        f"✓ VERIFIED ATTRIBUTION<br/>"
        f"<font size='11'>RECIPIENT: {escape(str(recipient).upper())}</font>"
        if match
        else
        "✕ INVESTIGATION NOT VERIFIED"
    )

    verdict_table = Table(
        [[Paragraph(verdict, verdict_style)]],
        colWidths=[180 * mm],
        hAlign="CENTER",
    )

    verdict_table.setStyle(
        TableStyle(
            [
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    1.2,
                    colors.HexColor("#253B53"),
                ),
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, -1),
                    colors.HexColor("#EEF7F3"),
                ),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )

    story.extend(
        [
            verdict_table,
            Spacer(1, 8),

            field_table(
                [
                    ("Generated", generated_at),
                    ("Operating mode", "Offline / air-gapped prototype"),
                    ("Algorithm suite", ALGO_SUITE),
                ]
            ),

            Paragraph("1. Document Identity", heading_style),

            field_table(
                [
                    ("Document ID", document_id),
                    ("Event ID", event_id),
                    ("Recipient", recipient),
                    ("Block index", block_index),
                    ("Ledger timestamp", ledger_timestamp),
                    ("Block hash", block_hash),
                ]
            ),

            Paragraph("2. Forensic Watermark Evidence", heading_style),

            field_table(
                [
                    (
                        "Document short ID",
                        extracted.get("documentShortId"),
                    ),
                    (
                        "Extracted commitment",
                        watermark_commitment,
                    ),
                    (
                        "Recorded commitment",
                        recorded_commitment,
                    ),
                    (
                        "Commitment match",
                        "YES" if watermark_commitment == recorded_commitment
                        else "NO",
                    ),
                ]
            ),

            Paragraph("3. Cryptographic Verification", heading_style),

            field_table(
                [
                    ("Key encapsulation", "ML-KEM-768"),
                    ("Digital signature", "ML-DSA-65"),
                    ("Payload encryption", "AES-256-GCM"),
                    ("Hash / commitment", "SHA3-256"),
                    (
                        "Recipient signature",
                        "VALID" if recipient_signature_valid else "INVALID",
                    ),
                    (
                        "Signature length",
                        signature_length,
                    ),
                    (
                        "Signature fingerprint",
                        signature_fingerprint,
                    ),
                ]
            ),

            Paragraph("4. Validator Consensus & Ledger", heading_style),

            field_table(
                [
                    (
                        "Ledger validation",
                        "VALID" if ledger_valid else "INVALID",
                    ),
                    (
                        "Blocks validated",
                        ledger.get("blocksValidated", "—"),
                    ),
                    (
                        "Required quorum",
                        f"{quorum} of {validator_count}",
                    ),
                    (
                        "Validator signatures",
                        validator_signature_count,
                    ),
                    (
                        "Transaction / Merkle root",
                        evidence.get("merkleRoot") or "—",
                    ),
                ]
            ),

            Paragraph("5. Evidence Integrity Matrix", heading_style),
        ]
    )

    checks = [
        [
            para("Integrity check", small_style),
            para("Result", small_style),
        ],
        [
            para("Forensic watermark extracted", small_style),
            para(result(bool(extracted)), small_style),
        ],
        [
            para("Watermark matched ledger commitment", small_style),
            para(
                result(
                    watermark_commitment == recorded_commitment
                    and watermark_commitment != "—"
                ),
                small_style,
            ),
        ],
        [
            para("Recipient ML-DSA signature verified", small_style),
            para(result(recipient_signature_valid), small_style),
        ],
        [
            para("Hash-chained ledger verified", small_style),
            para(result(ledger_valid), small_style),
        ],
        [
            para("Validator quorum satisfied", small_style),
            para(result(ledger_valid), small_style),
        ],
    ]

    checks_table = Table(
        checks,
        colWidths=[145 * mm, 35 * mm],
        hAlign="LEFT",
    )

    checks_table.setStyle(
        TableStyle(
            [
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.35,
                    colors.HexColor("#B8C2CC"),
                ),
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#172033"),
                ),
                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white,
                ),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ALIGN", (1, 1), (1, -1), "CENTER"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )

    story.extend(
        [
            checks_table,

            Paragraph("6. Final Forensic Determination", heading_style),

            para(
                (
                    f"The submitted PDF was cryptographically matched "
                    f"to the recorded decryption event for recipient "
                    f"'{recipient}'. The extracted watermark commitment "
                    f"matches the ledger commitment, the recipient ML-DSA "
                    f"signature is valid, and the recorded validator "
                    f"quorum is satisfied."
                )
                if match
                else
                (
                    "The submitted PDF could not be cryptographically "
                    "verified against a valid forensic decryption record."
                )
            ),

            Spacer(1, 8),

            field_table(
                [
                    (
                        "FINAL VERDICT",
                        f"DOCUMENT ATTRIBUTED TO {str(recipient).upper()}"
                        if match
                        else "NO VERIFIED ATTRIBUTION",
                    ),
                    (
                        "Evidence status",
                        "VERIFIED" if match else "NOT VERIFIED",
                    ),
                ]
            ),

            Paragraph("7. Evidence Handling", heading_style),

            para(
                "This report contains verification metadata and a short "
                "fingerprint of the recipient signature. The full signature "
                "is intentionally not printed into the presentation report. "
                "Private keys, vault passwords, and other secret material "
                "are never included."
            ),

            Paragraph("8. Prototype Boundary", heading_style),

            para(
                "This report describes the current AegisTrace prototype. "
                "The four validators are logical independent identities on "
                "one machine. Production deployment should place validator "
                "services and protected signing keys on separate air-gapped "
                "hosts and use a real permissioned DLT/consensus layer. "
                "The current PDF watermark path rasterises pages and should "
                "be strengthened for print/scan and heavy recompression "
                "scenarios."
            ),

            Spacer(1, 10),

            para(
                "Generated locally by AegisTrace. This document is an "
                "evidence presentation artifact and its conclusions are "
                "limited to the verification results recorded above.",
                small_style,
            ),
        ]
    )

    # ------------------------------------------------------------
    # BUILD PDF
    # ------------------------------------------------------------

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
        title="AegisTrace Forensic Attribution Report",
        author="AegisTrace",
    )

    doc.build(story)

    return output_path

    return output_path
def dashboard() -> dict[str, Any]:
    ledger = ensure_ledger()
    validation = verify_ledger()
    return {
        "algorithmSuite": ALGO_SUITE,
        "offline": True,
        "identities": [
            {"id": identity["id"], "displayName": identity["displayName"], "role": identity["role"]}
            for identity in list_identities()
        ],
        "ledger": {"blocks": len(ledger["blocks"]), **validation},
    }
