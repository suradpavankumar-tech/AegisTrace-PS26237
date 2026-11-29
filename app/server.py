from __future__ import annotations
import os
import json
import zipfile

# Ensure demo mode & default vault password are set for seamless cloud/web deployment
os.environ.setdefault("AEGISTTRACE_DEMO_MODE", "1")
os.environ.setdefault("AEGISTTRACE_VAULT_PASSWORD", "AegisTrace-DEMO-ONLY")

import shutil
import uuid
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from app import core


ROOT = Path(__file__).resolve().parents[1]
UPLOADS = ROOT / "work" / "uploads"
OUTPUTS = ROOT / "outputs"

app = FastAPI(title="AegisTrace", version="1.1.0")
app.mount("/static", StaticFiles(directory=ROOT / "app" / "static"), name="static")


def safe_name(value: str) -> str:
    candidate = Path(value or "upload.pdf").name
    return "".join(char for char in candidate if char.isalnum() or char in "._-")


def save_upload(upload: UploadFile, directory: Path, max_bytes: int = 50 * 1024 * 1024) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    safe = safe_name(upload.filename or "upload.pdf")
    if not safe:
        raise core.AegisError("The uploaded filename is invalid.")
    name = f"{uuid.uuid4().hex[:8]}-{safe}"
    target = directory / name
    total = 0
    try:
        with target.open("wb") as handle:
            while True:
                chunk = upload.file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise core.AegisError("Upload exceeds the 50 MiB offline prototype limit.")
                handle.write(chunk)
        return target
    except Exception:
        target.unlink(missing_ok=True)
        raise


def app_error(error: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(error))


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")


@app.get("/api/dashboard")
def get_dashboard() -> dict:
    try:
        return core.dashboard()
    except Exception as error:
        raise app_error(error) from error


@app.get("/api/identities")
def get_identities() -> list[dict]:
    try:
        return core.list_identities()
    except Exception as error:
        raise app_error(error) from error


@app.post("/api/demo/bootstrap")
def bootstrap_demo() -> dict:
    try:
        os.environ["AEGISTTRACE_DEMO_MODE"] = "1"
        os.environ.setdefault("AEGISTTRACE_VAULT_PASSWORD", "AegisTrace-DEMO-ONLY")
        for name, role in (("sender", "sender"), ("alice", "recipient"), ("bob", "recipient")):
            core.provision_identity(name, role)
        return {"message": "Offline demo identities are ready.", "dashboard": core.dashboard()}
    except Exception as error:
        raise app_error(error) from error


@app.post("/api/identities")
def create_identity(name: str = Form(...), role: str = Form("recipient")) -> dict:
    try:
        return core.provision_identity(name, role)
    except core.AegisError as error:
        raise app_error(error) from error


@app.post("/api/packages")
def seal_package(
    document: UploadFile = File(...),
    sender: str = Form(...),
    recipients: str = Form(...),
) -> dict:
    try:
        source = save_upload(document, UPLOADS)
        selected = [item.strip() for item in recipients.split(",") if item.strip()]
        package_name = f"{source.stem}-{uuid.uuid4().hex[:8]}.atrace.json"
        output = OUTPUTS / package_name
        result = core.create_package(source, sender, selected, output)
        return {**result, "downloadUrl": f"/api/outputs/{package_name}"}
    except Exception as error:
        raise app_error(error) from error

def create_evidence_package(
    finding: dict,
    report_path: Path,
    output_path: Path,
) -> Path:
    """
    Create a portable forensic evidence package.

    Contains:
      - presentation-ready forensic report
      - extracted watermark evidence
      - cryptographic/ledger proof
      - human-readable README

    Never includes private keys, vault passwords, or secret material.
    """

    output_path.parent.mkdir(parents=True, exist_ok=True)

    extracted = finding.get("extracted") or {}
    attribution = finding.get("attribution") or {}
    ledger = finding.get("ledgerValidation") or {}
    evidence = finding.get("evidence") or {}
    record = evidence.get("record") or {}
    validator_signatures = evidence.get("validatorSignatures") or {}

    recipient = (
        attribution.get("recipientId")
        or record.get("recipientId")
        or "unknown"
    )

    event_id = (
        attribution.get("eventId")
        or record.get("eventId")
        or "unknown"
    )

    document_id = (
        attribution.get("documentId")
        or record.get("documentId")
        or "unknown"
    )

    watermark_evidence = {
        "schema": "aegistrace-watermark-evidence/1",
        "documentShortId": extracted.get("documentShortId"),
        "watermarkToken": extracted.get("watermarkToken"),
        "watermarkCommitment": extracted.get("commitment"),
        "recordedCommitment": record.get("watermarkCommitment"),
        "commitmentMatch": (
            extracted.get("commitment")
            == record.get("watermarkCommitment")
        ),
        "documentId": document_id,
        "recipientId": recipient,
        "eventId": event_id,
    }

    ledger_proof = {
        "schema": "aegistrace-ledger-proof/1",
        "algorithmSuite": record.get("algorithmSuite"),
        "documentId": document_id,
        "eventId": event_id,
        "recipientId": recipient,
        "blockIndex": attribution.get("blockIndex"),
        "blockHash": attribution.get("blockHash"),
        "previousHash": record.get("previousHash"),
        "transactionCommitment": record.get("watermarkCommitment"),
        "merkleRoot": evidence.get("merkleRoot"),
        "ledgerValidation": ledger,
        "recipientSignatureValid": finding.get(
            "recipientSignatureValid"
        ),
        "recipientSignKeyFingerprint": record.get(
            "recipientSignKeyFingerprint"
        ),
        "validatorCount": ledger.get("validatorCount"),
        "requiredQuorum": ledger.get("quorum"),
        "validatorSignatureCount": len(
            validator_signatures
        ),
        "validatorIds": list(
            validator_signatures.keys()
        ),
    }

    readme = f"""AEGISTRACE FORENSIC EVIDENCE PACKAGE
=====================================

Purpose
-------
This package contains the cryptographic evidence generated during an
AegisTrace forensic attribution investigation.

Investigation
-------------
Document ID: {document_id}
Event ID:    {event_id}
Recipient:   {recipient}
Attribution: {"VERIFIED" if finding.get("match") else "NOT VERIFIED"}

Verification Status
-------------------
Watermark commitment match:
    {watermark_evidence["commitmentMatch"]}

Recipient ML-DSA signature:
    {"VALID" if finding.get("recipientSignatureValid") else "INVALID"}

Ledger validation:
    {"VALID" if ledger.get("valid") else "INVALID"}

Validator quorum:
    {ledger.get("quorum", "unknown")} of {ledger.get("validatorCount", "unknown")}

Included Files
--------------
1. forensic-report.pdf
   Presentation-ready forensic attribution report.

2. watermark-evidence.json
   Extracted watermark and commitment evidence.

3. ledger-proof.json
   Ledger, cryptographic, and validator verification metadata.

4. README.txt
   This document.

Security
--------
Private keys, vault passwords, decrypted key material, and other secrets
are intentionally excluded from this package.

Algorithm Suite
---------------
{record.get("algorithmSuite", "AegisTrace cryptographic suite")}

Prototype Boundary
------------------
The current prototype uses logical validator identities on one machine.
A production deployment should use independent air-gapped validator
services and protected signing hardware / a permissioned DLT.

Generated by
------------
AegisTrace
"""

    watermark_json = json.dumps(
        watermark_evidence,
        indent=2,
        sort_keys=True,
    )

    ledger_json = json.dumps(
        ledger_proof,
        indent=2,
        sort_keys=True,
    )

    with zipfile.ZipFile(
        output_path,
        "w",
        compression=zipfile.ZIP_DEFLATED,
    ) as archive:

        if report_path.exists():
            archive.write(
                report_path,
                arcname="forensic-report.pdf",
            )

        archive.writestr(
            "watermark-evidence.json",
            watermark_json,
        )

        archive.writestr(
            "ledger-proof.json",
            ledger_json,
        )

        archive.writestr(
            "README.txt",
            readme,
        )

    return output_path

@app.post("/api/decrypt")
def decrypt_package(
    package: UploadFile = File(...),
    recipient: str = Form(...),
) -> dict:
    try:
        uploaded_package = save_upload(package, UPLOADS)
        output_name = f"watermarked-{recipient}-{uuid.uuid4().hex[:8]}.pdf"
        result = core.decrypt_and_fingerprint(uploaded_package, recipient, OUTPUTS / output_name)
        return {
            **result,
            "downloadUrl": f"/api/outputs/{output_name}",
            "watermarkToken": "Stored only in the forensic payload; use investigation to recover it.",
        }
    except Exception as error:
        raise app_error(error) from error


@app.post("/api/investigate")
def investigate_leak(leaked_file: UploadFile = File(...)) -> dict:
    try:
        leaked = save_upload(leaked_file, UPLOADS)
        finding = core.investigate(leaked)

        if finding.get("match"):
            event_id = (
                finding.get("attribution", {}).get("eventId")
                or uuid.uuid4().hex[:12]
            )

            report_name = f"forensic-report-{event_id}.pdf"
            report_path = OUTPUTS / report_name

            core.generate_evidence_report(
                finding,
                report_path,
            )

            finding["reportDownloadUrl"] = (
                f"/api/outputs/{report_name}"
            )

            package_name = f"aegistrace-evidence-{event_id}.zip"
            package_path = OUTPUTS / package_name

            create_evidence_package(
                finding=finding,
                report_path=report_path,
                output_path=package_path,
)

            finding["evidencePackageUrl"] = (
    f"/api/outputs/{package_name}"
)

            finding["evidencePackageName"] = package_name

        return finding

    except core.AegisError as error:
        message = str(error)

        lowered = message.lower()

        if any(
            word in lowered
            for word in [
                "ledger",
                "hash",
                "block",
                "validator",
                "quorum",
                "signature",
                "commitment",
            ]
        ):
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "EVIDENCE_INTEGRITY_FAILURE",
                    "status": "TAMPERED",
                    "message": message,
                    "userMessage": (
                        "The forensic evidence could not be verified. "
                        "The ledger, hash chain, signature, or validator "
                        "evidence appears to have been modified or is invalid."
                    ),
                },
            ) from error

        if any(
            word in lowered
            for word in [
                "watermark",
                "fingerprint",
                "no matching",
                "not found",
            ]
        ):
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "FORENSIC_MATCH_FAILURE",
                    "status": "NO_MATCH",
                    "message": message,
                    "userMessage": (
                        "No valid forensic attribution could be established "
                        "from the submitted document."
                    ),
                },
            ) from error

        raise HTTPException(
            status_code=400,
            detail={
                "code": "INVESTIGATION_ERROR",
                "status": "ERROR",
                "message": message,
                "userMessage": "The investigation could not be completed.",
            },
        ) from error
    except Exception as error:
        raise app_error(error) from error


@app.get("/api/outputs/{filename}")
def download_output(filename: str) -> FileResponse:
    path = OUTPUTS / safe_name(filename)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Output file was not found.")
    media_type = "application/pdf" if path.suffix.lower() == ".pdf" else "application/json"
    return FileResponse(path, media_type=media_type, filename=path.name)

