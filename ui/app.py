"""Read-only demo/proof UI for the judgment repository pipeline.

This is a visualization layer only. It calls the existing, unmodified
crypto/stego/repository functions and displays their real return values --
nothing here is mocked, hardcoded, or simulated. No cryptographic or
steganographic logic is duplicated or reimplemented.

Run with:  python ui/app.py
Then open: http://127.0.0.1:5000
"""
import json
import sys
import threading
import time
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request, stream_with_context

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src import repository  # noqa: E402
from src.crypto.entropy import shannon_entropy  # noqa: E402

app = Flask(__name__)

REPO_ROOT = PROJECT_ROOT / "legal_repo"
PDFS_ROOT = PROJECT_ROOT / "pdfs"

# Cosmetic-only delay between step-reveal events, purely for visual pacing
# in a live demo. The real pipeline does not pause between these calls --
# per the batch reports, a full retrieve (all 5 steps) actually completes
# in well under a second (~0.17-0.85s depending on tier). This constant
# has no effect on any computed value, only on how fast the UI reveals
# already-computed results.
STEP_REVEAL_DELAY_SECONDS = 0.4


def get_paths() -> repository.RepoPaths:
    return repository.repo_paths(REPO_ROOT)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/retrieve_steps/<doc_id>")
def api_retrieve_steps(doc_id):
    """Server-Sent Events stream of the real retrieve/verify pipeline,
    one event per stage, in the exact order and with the exact gating
    src.repository.retrieve_document_steps implements.
    """
    paths = get_paths()

    def event_stream():
        for step in repository.retrieve_document_steps(paths, doc_id):
            yield f"data: {json.dumps(step)}\n\n"
            time.sleep(STEP_REVEAL_DELAY_SECONDS)  # cosmetic only -- see module docstring

    return Response(stream_with_context(event_stream()), mimetype="text/event-stream")


@app.route("/api/recovered_pdf/<doc_id>")
def api_recovered_pdf(doc_id):
    """Serve the actually-decrypted PDF bytes for the 'View Recovered PDF'
    button -- only reachable if the real pipeline reports VALID.
    """
    paths = get_paths()
    try:
        result = repository.retrieve_document(paths, doc_id)
    except repository.DocumentNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except repository.RepositoryError as exc:
        return jsonify({"error": str(exc)}), 500

    if result.recovered_pdf is None:
        return jsonify({"error": result.error or "Document could not be decrypted (tampered or invalid)."}), 409

    return Response(result.recovered_pdf, mimetype="application/pdf")


@app.route("/api/entropy/<doc_id>")
def api_entropy(doc_id):
    """Shannon entropy of the real original PDF, the real ciphertext, and
    the real stego image -- computed fresh from disk on every request,
    never cached or pre-baked.
    """
    paths = get_paths()
    manifest = repository.list_documents(paths)
    meta = manifest.get(doc_id)
    if meta is None:
        return jsonify({"error": f"No document found with doc_id={doc_id!r}"}), 404

    enc_path = paths.encrypted / f"{doc_id}.enc"
    stego_path = paths.stego / f"{doc_id}.png"
    original_path = PDFS_ROOT / meta.get("filename", "")

    def entropy_of(path: Path):
        if not path.exists():
            return None
        data = path.read_bytes()
        return {"bytes": len(data), "entropy": round(shannon_entropy(data), 4)}

    return jsonify(
        {
            "doc_id": doc_id,
            "filename": meta.get("filename"),
            "original": entropy_of(original_path),
            "encrypted": entropy_of(enc_path),
            "stego": entropy_of(stego_path),
            "theoretical_max": 8.0,
        }
    )


@app.route("/api/tamper_status/<doc_id>")
def api_tamper_status(doc_id):
    """Lightweight real check of current VALID/TAMPERED status, without
    writing a recovered file -- used by the frontend to show current
    state before the user clicks 'Run retrieval'.
    """
    paths = get_paths()
    try:
        result = repository.verify_document(paths, doc_id)
    except repository.DocumentNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except repository.RepositoryError as exc:
        return jsonify({"error": str(exc)}), 500
    return jsonify(
        {
            "doc_id": doc_id,
            "filename": result.filename,
            "valid": result.valid,
            "hash_match": result.hash_match,
            "signature_valid": result.signature_valid,
            "error": result.error,
        }
    )


if __name__ == "__main__":
    if not REPO_ROOT.exists():
        raise SystemExit(f"legal_repo not found at {REPO_ROOT} -- run 'python cli.py init' first.")
    # Werkzeug's auto-reloader installs signal handlers, which Python only
    # allows from the main thread. When launched from an IDE runner / notebook
    # (non-main thread), fall back to running without the reloader.
    in_main_thread = threading.current_thread() is threading.main_thread()
    app.run(debug=True, port=5000, use_reloader=in_main_thread)
