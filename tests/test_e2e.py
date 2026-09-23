import os
import sys
import uuid
from pathlib import Path

import pymupdf

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import core


def make_sample_pdf(path: Path) -> None:
    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 100), "AegisTrace confidential briefing", fontsize=20)
    page.insert_text((72, 135), "For authorised recipients only.", fontsize=12)
    document.save(path)
    document.close()


def run_e2e() -> None:
    # Use a unique run namespace rather than deleting shared state. This makes the
    # test safe on Windows/OneDrive and safe to repeat without destructive cleanup.
    os.environ["AEGISTTRACE_DEMO_MODE"] = "1"
    run_id = uuid.uuid4().hex[:10]
    work = ROOT / "work" / "test" / run_id
    outputs = ROOT / "outputs"
    work.mkdir(parents=True, exist_ok=True)
    outputs.mkdir(parents=True, exist_ok=True)

    sender = f"sender-{run_id}"
    alice = f"alice-{run_id}"
    bob = f"bob-{run_id}"
    source = work / "briefing.pdf"
    package = work / "briefing.atrace.json"
    leaked = outputs / f"alice-copy-{run_id}.pdf"
    second = outputs / f"bob-copy-{run_id}.pdf"

    make_sample_pdf(source)
    core.provision_identity(sender, "sender")
    core.provision_identity(alice, "recipient")
    core.provision_identity(bob, "recipient")
    core.create_package(source, sender, [alice, bob], package)

    issued = core.decrypt_and_fingerprint(package, alice, leaked)
    issued_bob = core.decrypt_and_fingerprint(package, bob, second)
    finding = core.investigate(leaked)

    assert issued["record"]["watermarkCommitment"] != issued_bob["record"]["watermarkCommitment"]
    assert leaked.is_file()
    assert second.is_file()
    assert finding["match"] is True
    assert finding["attribution"]["recipientId"] == alice.lower()
    assert finding["attribution"]["eventId"] == issued["record"]["eventId"]
    assert finding["recipientSignatureValid"] is True
    assert finding["ledgerValidation"]["valid"] is True
    print("E2E PASS: PQC encryption, unique watermarking, recipient signature, validator quorum, and attribution verified.")


def test_e2e():
    run_e2e()


if __name__ == "__main__":
    run_e2e()
