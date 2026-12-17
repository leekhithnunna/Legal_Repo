"""Page-count-filtered batch ingestion + performance reporting.

Processes a folder of judgment PDFs in three ordered passes -- all 1-page
PDFs, then all 2-page PDFs, then everything with 3+ pages -- which doubles
as a natural benchmark of how page count affects AES/RSA/stego timing.
"""
from __future__ import annotations

import io
import json
import logging
import shutil
import sys
import time
from pathlib import Path
from typing import Iterable, Optional

from pypdf import PdfReader
from pypdf.errors import PdfReadError
from tqdm import tqdm

from . import repository
from .stego import lsb

# Many judgment PDFs in this corpus have malformed headers/xrefs that pypdf
# recovers from but logs verbosely (WARNING level) on every read -- silence
# that so a 48k-document run doesn't spend its time writing megabytes of
# recoverable-error noise to the log.
logging.getLogger("pypdf").setLevel(logging.ERROR)

PAGE_BUCKETS = ("1", "2", "3+")


def get_page_count(pdf_path: Path) -> int:
    reader = PdfReader(str(pdf_path))
    return len(reader.pages)


def _bucket_for(page_count: int) -> str:
    if page_count == 1:
        return "1"
    if page_count == 2:
        return "2"
    return "3+"


def discover_pdfs(folder: Path) -> list[Path]:
    return sorted(Path(folder).glob("*.pdf"))


def already_processed_filenames(paths: repository.RepoPaths) -> set[str]:
    """Filenames already recorded in manifest.json (store'd or batch'd), for
    resuming an interrupted batch run without reprocessing documents.
    """
    manifest = repository.list_documents(paths)
    return {meta.get("filename") for meta in manifest.values() if meta.get("filename")}


def classify_pdfs(
    pdf_paths: Iterable[Path], already_processed: Optional[set[str]] = None
) -> tuple[dict[str, list[Path]], list[dict], list[Path]]:
    """Read each PDF's page count and bucket it, skipping any filename
    already present in already_processed. Returns (buckets, failures, skipped).
    """
    already_processed = already_processed or set()
    buckets: dict[str, list[Path]] = {b: [] for b in PAGE_BUCKETS}
    failures: list[dict] = []
    skipped: list[Path] = []
    for path in pdf_paths:
        if path.name in already_processed:
            skipped.append(path)
            continue
        try:
            count = get_page_count(path)
            buckets[_bucket_for(count)].append(path)
        except (PdfReadError, OSError, ValueError) as exc:
            failures.append({"file": str(path), "stage": "page_count", "error": str(exc)})
    return buckets, failures, skipped


def estimate_stego_size_bytes() -> int:
    """Measure the on-disk PNG size of a representative stego image (fixed-
    size crypto fields + an average-length filename) to project repository
    disk usage before a large batch run.
    """
    sample_bundle = {
        "wrapped_key": "A" * 344,  # base64 of a 256-byte RSA-2048 OAEP ciphertext
        "nonce": "A" * 16,  # base64 of 12 bytes
        "auth_tag": "A" * 24,  # base64 of 16 bytes
        "doc_hash": "a" * 64,  # SHA-256 hex
        "signature": "A" * 344,  # base64 of a 256-byte RSA-2048 PSS signature
        "filename": "0" * 40 + ".pdf",
        "timestamp": "2026-09-14T09:37:10.137558+00:00",
    }
    payload = json.dumps(sample_bundle).encode("utf-8")
    cover = lsb.generate_cover_image(len(payload))
    stego = lsb.embed(cover, payload)
    buf = io.BytesIO()
    stego.save(buf, format="PNG")
    return len(buf.getvalue())


def estimate_disk_requirement(paths: repository.RepoPaths, pdf_paths: list[Path], margin: float = 1.15) -> dict:
    """Project repository growth for storing pdf_paths: ciphertext size
    equals source PDF size (GCM adds no padding), plus a small stego PNG
    per document, with a safety margin applied on top.
    """
    total_source_bytes = sum(p.stat().st_size for p in pdf_paths)
    stego_est_bytes = estimate_stego_size_bytes()
    projected_bytes = int((total_source_bytes + len(pdf_paths) * stego_est_bytes) * margin)
    free_bytes = shutil.disk_usage(paths.root).free
    return {
        "count": len(pdf_paths),
        "total_source_bytes": total_source_bytes,
        "stego_est_bytes": stego_est_bytes,
        "projected_bytes": projected_bytes,
        "free_bytes": free_bytes,
        "sufficient": free_bytes > projected_bytes,
    }


def run_batch(
    paths: repository.RepoPaths,
    pdf_paths: list[Path],
    batch_label: str,
    private_key_password: Optional[str] = None,
    limit: Optional[int] = None,
    on_progress=None,
    show_progress: bool = True,
) -> dict:
    """Store every PDF in pdf_paths (already bucketed) and write a report."""
    if limit is not None:
        pdf_paths = pdf_paths[:limit]

    keys = repository.load_keys(paths, private_key_password)

    processed = []
    failures = []
    start = time.perf_counter()

    # file=sys.stdout (rather than tqdm's default stderr) keeps this bar's
    # writes in the same buffered stream as click's stdout echoes, so a
    # `> log 2>&1` redirect can't interleave the two out of order.
    iterator = tqdm(
        pdf_paths,
        desc=f"{batch_label}-page",
        unit="doc",
        file=sys.stdout,
        mininterval=1.0,
        dynamic_ncols=True,
    ) if show_progress else pdf_paths

    for path in iterator:
        doc_start = time.perf_counter()
        try:
            page_count = get_page_count(path)
            doc_id = repository.store_document(
                paths, path, page_count=page_count, batch_label=batch_label, keys=keys
            )
            elapsed = time.perf_counter() - doc_start
            processed.append({"file": str(path), "doc_id": doc_id, "seconds": elapsed})
        except Exception as exc:
            failures.append({"file": str(path), "stage": "store", "error": str(exc)})
        if on_progress:
            on_progress(path, len(processed), len(failures), len(pdf_paths))

    total_time = time.perf_counter() - start

    paths.logs.mkdir(parents=True, exist_ok=True)
    report_path = paths.logs / f"batch_{batch_label}_report.json"

    # Merge with any existing report for this tier so a resumed run (after
    # a crash or interruption) accumulates totals instead of clobbering
    # the prior run's stats.
    previous = None
    if report_path.exists():
        try:
            previous = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            previous = None

    if previous:
        documents = previous.get("documents", []) + processed
        all_failures = previous.get("failures", []) + failures
        total_seconds = previous.get("total_seconds", 0.0) + total_time
        requested = previous.get("requested", 0) + len(pdf_paths)
        runs = previous.get("runs", 1) + 1
    else:
        documents = processed
        all_failures = failures
        total_seconds = total_time
        requested = len(pdf_paths)
        runs = 1

    processed_count = len(documents)
    failed_count = len(all_failures)
    avg_time = (total_seconds / processed_count) if processed_count else 0.0

    report = {
        "batch": batch_label,
        "runs": runs,
        "requested": requested,
        "processed": processed_count,
        "failed": failed_count,
        "total_seconds": total_seconds,
        "avg_seconds_per_doc": avg_time,
        "documents": documents,
        "failures": all_failures,
    }

    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    return report
