# Legal_Repo: Secure & Tamper-Proof Multilingual Legal Judgment Repository

**Team 08 — Applied Cryptography Course Project**
Leekhith Nunna, K. Yeseswini, Mukkheshh V
Amrita School of Computing, Bangalore

A working, end-to-end cryptographic pipeline that takes a legal judgment PDF (in any language/script), **encrypts** it, **protects the encryption key**, **verifies its integrity**, **authenticates** it with a digital signature, **conceals all cryptographic metadata** inside an ordinary-looking image using steganography, and stores the result in a local repository — with a CLI to drive the whole thing and a browser UI to visualize it happening, step by step, for a non-technical audience.

This is a demo/proof-of-concept for an academic project, not a production security system. The design deliberately prioritizes **clarity, correctness, and provability** over hardening — every claim this system makes about itself is something you can re-run and verify yourself.

---

## Table of contents

1. [Why this project — the novelty](#1-why-this-project--the-novelty)
2. [System architecture](#2-system-architecture)
3. [Project structure — every folder and file explained](#3-project-structure--every-folder-and-file-explained)
4. [Cryptographic design](#4-cryptographic-design)
5. [Steganography design](#5-steganography-design)
6. [Repository storage layout](#6-repository-storage-layout)
7. [Worked example — input to output](#7-worked-example--input-to-output)
8. [CLI reference](#8-cli-reference)
9. [Web UI — the proof/demo visualizer](#9-web-ui--the-proofdemo-visualizer)
10. [Batch processing & real performance data](#10-batch-processing--real-performance-data)
11. [Setup & installation](#11-setup--installation)
12. [Testing / demo checklist](#12-testing--demo-checklist)
13. [Known limitations & future work](#13-known-limitations--future-work)

---

## 1. Why this project — the novelty

Most of the surveyed literature for this course falls into one of three camps:

| Approach | What it does | Weakness this project addresses |
|---|---|---|
| Plain encryption-at-rest systems | Encrypt the file, store the key in config/DB | Key and ciphertext live in the same trust boundary — compromise one, compromise both |
| ML/DL-based "is this encrypted / is this tampered" detectors | Train a classifier to guess file state | **Probabilistic**, needs training data, can be wrong, cannot be used as legal/forensic proof |
| Blockchain-based tamper-evidence systems | Consensus ledger for hash records | Consensus/infrastructure overhead a single-institution repository doesn't need |

**This project's actual novelty is combining four already-proven primitives in one deliberately layered pipeline, rather than inventing new cryptography:**

- **Deterministic, not probabilistic, proof.** Whether this repository's data has been tampered with is a mathematical fact (an AES-GCM auth tag either verifies or it doesn't; a SHA-256 hash either matches or it doesn't) — never a model's confidence score. This is directly demonstrated by the [entropy proof](#9-web-ui--the-proofdemo-visualizer): Shannon entropy is a measured, recomputed-on-demand quantity, not a trained guess.
- **Steganography hides the *entire* metadata bundle, not just one secret.** The wrapped AES key, nonce, GCM auth tag, SHA-256 hash, and RSA-PSS signature are all hidden together inside one cover image's LSBs. An attacker who obtains the ciphertext file alone has nothing — no key, no hash to check against, no signature to attack.
- **The cover image is a separate asset, never the judgment itself.** Unlike linguistic/text steganography approaches in the survey, this design never modifies a single byte of the actual legal document — an authenticity requirement specific to judicial records, where even a visually-invisible edit to the source text would be unacceptable.
- **Genuinely multilingual, with zero special-casing.** The entire pipeline operates on raw bytes — AES doesn't know or care whether the plaintext is English, Hindi, Tamil, or Gujarati. This was proven, not assumed: the full 46,581-document run included hundreds of vernacular-script judgments (Hindi, Gujarati, Tamil, Marathi, and more), processed through the identical code path as English documents.
- **Proven at real scale, not a toy demo.** 46,581 real Indian Supreme Court judgments, not a curated sample of five files — see [§10](#10-batch-processing--real-performance-data) for the actual timing and failure data from that run.
- **A found-and-fixed real engineering tradeoff, not a hypothetical one.** Mid-project, the cover-image design was found to scale to ~30GB of storage overhead for metadata alone at full corpus size — a real problem, caught before it became one, fixed by trading a small amount of visual cover-image "randomness" for a ~150x disk-size reduction with **zero loss of hiding capacity or security** (see [§5](#5-steganography-design)).

---

## 2. System architecture

### 2.1 Store (upload) path

```
                              INPUT: judgment.pdf (any language)
                                            │
                                            ▼
                          ┌─────────────────────────────────┐
                          │ 1. Read raw PDF bytes            │
                          └─────────────────┬─────────────────┘
                                            ▼
                          ┌─────────────────────────────────┐
                          │ 2. SHA-256(pdf_bytes) → doc_hash  │  src/crypto/hashing.py
                          └─────────────────┬─────────────────┘
                                            ▼
                          ┌─────────────────────────────────┐
                          │ 3. Generate random AES-256 key +  │  src/crypto/aes.py
                          │    fresh random 12-byte nonce     │
                          └─────────────────┬─────────────────┘
                                            ▼
                          ┌─────────────────────────────────┐
                          │ 4. AES-256-GCM encrypt            │  src/crypto/aes.py
                          │    → ciphertext + auth_tag        │
                          └─────────────────┬─────────────────┘
                                            ▼
              ┌─────────────────────────────┴─────────────────────────────┐
              ▼                                                           ▼
┌───────────────────────────────┐                       ┌───────────────────────────────┐
│ 5a. RSA-OAEP(SHA-256) encrypt   │  src/crypto/rsa_keys.py │ 5b. RSA-PSS sign doc_hash      │  src/crypto/signature.py
│     the AES key → wrapped_key  │                       │     with private key → signature│
└───────────────┬───────────────┘                       └───────────────┬───────────────┘
                └───────────────────────────┬───────────────────────────┘
                                            ▼
                          ┌─────────────────────────────────┐
                          │ 6. Build metadata bundle (JSON):  │
                          │    wrapped_key, nonce, auth_tag,  │
                          │    doc_hash, signature, filename, │
                          │    timestamp                      │
                          └─────────────────┬─────────────────┘
                                            ▼
                          ┌─────────────────────────────────┐
                          │ 7. LSB-embed bundle JSON into a   │  src/stego/lsb.py
                          │    generated cover image          │
                          │    → stego_image.png              │
                          └─────────────────┬─────────────────┘
                                            ▼
                    ┌────────────────────────────────────────────┐
                    │ 8. Save to repository:                      │  src/repository.py
                    │    legal_repo/encrypted/<doc_id>.enc         │
                    │    legal_repo/stego/<doc_id>.png             │
                    │    legal_repo/manifest.json  (index only —   │
                    │      filename/timestamp/page_count, NO       │
                    │      crypto secrets)                         │
                    └────────────────────────────────────────────┘
```

**The key design invariant:** nothing except the stego PNG's hidden LSB payload ever holds the AES key, the nonce, the auth tag, the hash, or the signature in the clear. `manifest.json` and the `.enc` file are both, by themselves, cryptographically useless to an attacker.

### 2.2 Retrieve (verify) path

```
                                  INPUT: doc_id
                                       │
                                       ▼
                    ┌──────────────────────────────────┐
                    │ 1. Load stego/<doc_id>.png         │
                    │    LSB-extract metadata JSON bundle │  src/stego/lsb.py
                    └──────────────────┬──────────────────┘
                                       ▼
                    ┌──────────────────────────────────┐
                    │ 2. RSA-OAEP decrypt wrapped_key     │  src/crypto/rsa_keys.py
                    │    using private key → aes_key      │
                    └──────────────────┬──────────────────┘
                                       ▼
                    ┌──────────────────────────────────┐
                    │ 3. Load encrypted/<doc_id>.enc      │
                    │    AES-256-GCM decrypt              │  src/crypto/aes.py
                    │    (auth tag verified as part of    │
                    │    decryption — tamper caught HERE, │
                    │    before any hash comparison)      │
                    └──────────────────┬──────────────────┘
                                       ▼
                    ┌──────────────────────────────────┐
                    │ 4. SHA-256(recovered_bytes)         │  src/crypto/hashing.py
                    │    compare vs. stored doc_hash      │
                    │    (only reached if step 3 succeeded)│
                    └──────────────────┬──────────────────┘
                                       ▼
                    ┌──────────────────────────────────┐
                    │ 5. RSA-PSS verify signature(doc_hash)│  src/crypto/signature.py
                    │    (runs UNCONDITIONALLY — even if  │
                    │    step 3/4 failed, this still runs  │
                    │    and reports its own real result) │
                    └──────────────────┬──────────────────┘
                                       ▼
                    ┌──────────────────────────────────┐
                    │ 6. Report:                          │
                    │    ✅ VALID    — hash matches AND    │
                    │                  signature verifies  │
                    │    ❌ TAMPERED — either check failed │
                    │    If VALID, write recovered PDF     │
                    └──────────────────────────────────┘
```

**Important, verified subtlety:** steps 4 and 5 are **not** simple sequential gates on each other. Step 3 (the AES-GCM auth tag check) and step 4 (the hash comparison) *are* gated — if step 3 fails, step 4 never runs at all (reported as "not reached", never a fabricated mismatch). But step 5 (the signature check) always runs independently, because it only depends on the `doc_hash` and `signature` values already extracted from the stego image in step 1 — it doesn't need the document to have decrypted successfully. This is why a tampered document can correctly report `signature valid: yes` even while reporting `TAMPERED` overall: the signature over the *original* hash is genuinely intact; what's broken is the ciphertext, a different attack surface. This exact behavior is implemented in `repository._verify_or_retrieve()` and is the same logic the [web UI's step generator](#9-web-ui--the-proofdemo-visualizer) mirrors.

---

## 3. Project structure — every folder and file explained

```
Legal_Document_AC/
├── README.md                  ← this file
├── requirements.txt           ← Python dependencies
├── cli.py                     ← top-level CLI entrypoint (run this)
│
├── src/                       ← all pipeline source code
│   ├── cli.py                  ← actual CLI implementation (click-based commands)
│   ├── repository.py           ← orchestrates the whole store/retrieve/verify pipeline
│   ├── batch.py                 ← page-count-staged batch ingestion + benchmarking
│   │
│   ├── crypto/                 ← every cryptographic primitive, one file per concern
│   │   ├── hashing.py            sha256_bytes() — SHA-256 integrity hash
│   │   ├── aes.py                AES-256-GCM authenticated encryption/decryption
│   │   ├── rsa_keys.py           RSA keypair gen/load, RSA-OAEP key wrap/unwrap
│   │   ├── signature.py          RSA-PSS sign/verify over a prehashed SHA-256 digest
│   │   └── entropy.py            Shannon entropy — the UI's quantitative confidentiality proof
│   │
│   └── stego/                  ← steganography, isolated from crypto logic
│       └── lsb.py                hand-rolled LSB embed()/extract(), cover image generator
│
├── ui/                         ← optional browser-based visualization layer (read-only)
│   ├── app.py                    Flask backend — calls into src/repository.py, nothing new
│   └── templates/
│       └── index.html            single-page vanilla JS/CSS frontend
│
├── legal_repo/                 ← THE REPOSITORY (created by `cli.py init`, gitignored-worthy)
│   ├── keys/
│   │   ├── repo_private_key.pem  RSA private key (2048-bit) — never leaves this machine
│   │   └── repo_public_key.pem   RSA public key
│   ├── encrypted/
│   │   └── <doc_id>.enc          AES-256-GCM ciphertext, ONE per stored document
│   ├── stego/
│   │   └── <doc_id>.png          cover image with hidden metadata bundle, one per document
│   ├── manifest.json             doc_id → filename/timestamp/page_count/batch index (no secrets)
│   ├── logs/
│   │   └── batch_<tier>_report.json   per-tier batch run reports (counts, timings, failures)
│   └── recovered/
│       └── <doc_id>_recovered.pdf     output of `retrieve`, written on success
│
├── pdfs/                       ← source corpus: 48,294 real Supreme Court judgment PDFs
├── judgments.csv               ← metadata for the source corpus (case numbers, language tags, etc.)
└── Peeta_sir/                  ← reference literature survey materials (paper, dataset)
```

### What each crypto module actually does

| File | Function(s) | Purpose |
|---|---|---|
| `hashing.py` | `sha256_bytes(data) -> hex` | SHA-256 digest of raw bytes, hex-encoded |
| `aes.py` | `generate_key()`, `generate_nonce()`, `aes_gcm_encrypt(data, key, nonce) -> (ciphertext, tag)`, `aes_gcm_decrypt(ciphertext, key, nonce, tag) -> data` | AES-256-GCM authenticated encryption via `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. No manual padding. Raises `InvalidTag` on any tampering. |
| `rsa_keys.py` | `generate_keypair()`, `save_keypair()`, `load_private_key()`, `load_public_key()`, `wrap_key()`, `unwrap_key()` | RSA-2048 keypair lifecycle; RSA-OAEP(SHA-256) key wrapping (never plain PKCS#1v1.5) |
| `signature.py` | `sign_hash()`, `verify_signature()` | RSA-PSS signatures over a **prehashed** SHA-256 digest (via `utils.Prehashed`) — signs the hash value directly, no double-hashing |
| `entropy.py` | `shannon_entropy(data) -> float` | Deterministic randomness measurement, 0.0–8.0 bits/byte, used to *prove* (not claim) confidentiality |

### What `stego/lsb.py` does

- `generate_cover_image(min_payload_bytes, seed=None)` — creates an auto-sized smooth two-color gradient PNG with guaranteed LSB capacity for the payload (see [§5](#5-steganography-design) for why it's a gradient, not noise)
- `embed(cover, payload) -> Image` — writes a 4-byte big-endian length header + the payload bytes into the least-significant bit of every R/G/B channel, vectorized with `numpy` for speed
- `extract(stego) -> bytes` — reads the LSBs back out, using the length header to know exactly where the payload ends

### What `repository.py` orchestrates

This is the only file that calls *both* the crypto and stego modules together — it never implements cryptography itself, only sequences calls to `src/crypto/*` and `src/stego/lsb.py`:

- `init_repository()` — generates the RSA keypair, creates the folder structure
- `store_document()` — the full store path from §2.1
- `verify_document()` / `retrieve_document()` — the full retrieve path from §2.2 (verify skips writing output; retrieve writes it)
- `retrieve_document_steps()` — a **generator** version of the retrieve path that yields progress after each stage, for the web UI's live step-reveal (added without touching the existing `retrieve_document`/`verify_document` used by the CLI)
- `list_documents()` — reads `manifest.json`
- `tamper_document()` — dev/demo utility: XOR-flips the first byte of a `.enc` file (self-inverse, so calling it twice restores the original — this is what `tamper-test --undo` uses)

### What `batch.py` does

Reads a folder of PDFs, buckets them by page count using `pypdf`, and processes them in three ordered passes (1-page → 2-page → 3+-page), writing a JSON performance report per tier. Also implements:
- **Resumability** — skips filenames already in `manifest.json`, so an interrupted run can restart without reprocessing
- **Disk-space pre-check** — estimates repository growth before starting and refuses to proceed if projected usage exceeds free space (unless overridden)
- **Failure isolation** — corrupt/unreadable PDFs are logged separately, never crash the batch

---

## 4. Cryptographic design

| Concern | Primitive used | Library call | Why |
|---|---|---|---|
| Document confidentiality + integrity | **AES-256-GCM** | `cryptography.hazmat.primitives.ciphers.aead.AESGCM` | Authenticated encryption in one operation — no manual padding, built-in tamper detection via the auth tag. A fresh random 12-byte nonce is generated per document; nonces are never reused with the same key (GCM nonce reuse is catastrophic). |
| Key protection | **RSA-2048 + OAEP(SHA-256)** | `padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)` | The AES key never leaves this process in the clear — it's wrapped under the repository's RSA public key immediately after generation. Plain PKCS#1v1.5 encryption padding is deliberately avoided (no longer considered secure). |
| Digital signature / authenticity | **RSA-PSS** over a prehashed SHA-256 digest | `padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)` + `utils.Prehashed(hashes.SHA256())` | Signs the SHA-256 hash value directly (not a double-hash of it), which is both more standard and easier to reason about. Stronger than plain PKCS#1v1.5 signatures used in some surveyed baselines. |
| Integrity check | **SHA-256** | `cryptography.hazmat.primitives.hashes` | Independent of GCM's auth tag — protects the authenticity *claim* itself (the hash gets signed), not just the ciphertext. |

### Why AES-GCM instead of AES-CBC

CBC only provides confidentiality and needs a separate MAC plus padding for integrity. GCM is an authenticated encryption mode providing both in one pass, is the current standard default (TLS 1.3 dropped CBC cipher suites entirely), and removes padding altogether. Since this project already layers SHA-256 + a signature on top, GCM's auth tag becomes an *extra, earlier* tamper-detection signal — not a load-bearing single point of failure — but it's still the correct default for any new implementation.

### Why both a hash+signature *and* an AEAD auth tag ("isn't that redundant?")

No — they protect different things, and this was directly verified by testing the actual failure path: with a single-byte ciphertext flip, GCM's authentication check fails and raises **during decryption itself**, before the SHA-256 comparison ever executes. So a tamper test does not independently demonstrate SHA-256 catching ciphertext tampering — what SHA-256 + the signature protect is the **metadata bundle itself** (the hash and signature values hidden in the stego image), a different attack surface from the ciphertext GCM protects. The layered design covers two separate things, not the same thing twice.

---

## 5. Steganography design

- **Method:** hand-rolled Least Significant Bit (LSB) embedding — no external steganography library, since implementing this directly is part of the project's demonstrated originality.
- **Payload:** the entire metadata bundle JSON (wrapped key + nonce + auth tag + hash + signature + filename + timestamp), UTF-8 encoded, prefixed with a 4-byte big-endian length header so extraction knows exactly where the payload ends.
- **Cover medium:** a separately generated image — **never** the judgment PDF itself, so the actual legal document content is never touched, altered, or re-encoded by the hiding process. This matters specifically for judicial records, where even an invisible edit to the source text would be unacceptable.
- **Why hide the *entire* bundle, not just the key:** even if an attacker obtains the `.enc` ciphertext file, they cannot decrypt or verify it without also locating and extracting the hidden bundle from the correct cover image — and even then, they'd still need the RSA private key to unwrap the AES key inside that bundle.

### A real engineering tradeoff, found and fixed mid-project

The first cover-image design filled each pixel with random per-pixel noise (to look "random" and avoid an obvious pattern). This defeated PNG compression almost entirely: each stego image came out around **656KB**. At the target scale of ~48,000 documents, that alone projected to **~30GB+** of storage for metadata images — a real risk given the ~59GB of free disk space measured at the time.

The fix: LSB hiding capacity depends only on **pixel count**, not on how visually "random" or compressible the cover looks — a smooth, low-frequency image carries the exact same payload with the exact same security properties. Switching to a two-color linear gradient cover (still auto-generated, still per-document, still passes the same capacity check) brought stego images down to **~2–4.5KB each**, a roughly **150x** reduction, with zero change to the hiding capacity or the crypto/stego logic itself. This held up at full scale: 46,581 real stego images total only **228MB**, not the ~30GB the original design would have produced. This tradeoff — *cover image entropy vs. compressibility* — is a legitimate, citable design decision for the report.

---

## 6. Repository storage layout

```
legal_repo/
├── keys/
│   ├── repo_private_key.pem     RSA-2048 private key (PEM, PKCS#8)
│   └── repo_public_key.pem      RSA-2048 public key (PEM, SubjectPublicKeyInfo)
├── encrypted/
│   └── <doc_id>.enc             raw AES-256-GCM ciphertext — SAME SIZE as the source PDF (no padding)
├── stego/
│   └── <doc_id>.png             cover image + hidden metadata bundle (~2-5KB each)
├── manifest.json                { doc_id: {filename, timestamp, page_count, batch, size_bytes} }
│                                  — an INDEX ONLY, contains zero cryptographic secrets
├── logs/
│   ├── batch_1_report.json      per-tier: requested/processed/failed, total_seconds, avg_seconds_per_doc,
│   ├── batch_2_report.json        per-document timing, and any failures with their error messages
│   ├── batch_3+_report.json
│   └── page_count_failures.json  PDFs that couldn't even be page-counted (corrupt/empty files)
└── recovered/
    └── <doc_id>_recovered.pdf   output of `cli.py retrieve`, written only on VALID
```

`doc_id` is a 16-hex-character random identifier (`uuid.uuid4().hex[:16]`) — it carries no information about the document itself, unlike the filename.

**The security invariant in one sentence:** if you deleted `manifest.json` entirely, you would lose *convenience* (no more human-readable index) but not *security* — every secret needed to decrypt and verify a document still only exists inside that document's own stego PNG.

---

## 7. Worked example — input to output

Using a real document from the stored corpus, doc_id `81e419e223ff4945`.

### Input

```
pdfs/-0___jonew__judis__10304.pdf     (5,799 bytes, 1-page judgment)
```

### Store

```bash
$ python cli.py store "pdfs/-0___jonew__judis__10304.pdf"
Stored document as doc_id=81e419e223ff4945
  encrypted: legal_repo\encrypted\81e419e223ff4945.enc
  stego:     legal_repo\stego\81e419e223ff4945.png
```

**What actually happened, with real intermediate values:**

| Stage | Real value produced |
|---|---|
| SHA-256 of original bytes | `e2eff9bfa3afc2a6efa0562cc99a6785a20286526e2904898921c4bd134a459e` |
| AES-256 key | 32 random bytes (never stored anywhere in the clear) |
| GCM nonce | 12 random bytes, e.g. `kRnpR4CUs0izLdf7` (base64) |
| Ciphertext | 5,799 bytes — same length as the plaintext (GCM adds no padding) |
| RSA-OAEP wrapped key | 256 bytes → `RmdUBfaCtaL9J6sYybFXSnRhflxQQQwiROyaumNTcLNpJi/WE1w8XN9R+h8AkrAD75...` (base64, truncated) |
| RSA-PSS signature | 256 bytes → `HoSbszuqb59d8FSYZ5uUCn6BOEZj8m6Zd3ej3gJTs5C2Y3bOhgkdLGyoAFvibHzzke7m...` (base64, truncated) |
| Stego cover image | auto-sized 512×512 PNG, ~4.2KB after embedding |

### Output

```
legal_repo/encrypted/81e419e223ff4945.enc     ← 5,799 bytes of unreadable binary ciphertext
legal_repo/stego/81e419e223ff4945.png         ← looks like an ordinary gradient image
```

Raw ciphertext bytes (first 200), for reference — genuinely unrecognizable, no `%PDF-` header:

```
b"{^\xe4\xdf\x02\x94\x03<\xb5\xb4\x85\x00:;\\\xaf&f\xa8\xb4*\x12\xd0\xbc\x8bU\xa1=\xf4Y\x8cL\xa4R..."
```

### Retrieve

```bash
$ python cli.py retrieve 81e419e223ff4945 --out demo_recovered.pdf
doc_id:    81e419e223ff4945
filename:  -0___jonew__judis__10304.pdf
timestamp: 2026-09-14T11:00:38.871322+00:00
hash match:      yes
signature valid: yes
VALID
recovered: demo_recovered.pdf
```

**Verification:** `demo_recovered.pdf` is **byte-for-byte identical** to the original — confirmed by matching SHA-256 hashes on both sides (`e2eff9bf...a459e` == `e2eff9bf...a459e`), not just "looks the same."

### Tamper detection (the same doc_id, deliberately corrupted)

```bash
$ python cli.py tamper-test 81e419e223ff4945
Tampered with encrypted/81e419e223ff4945.enc (flipped first byte).

$ python cli.py verify 81e419e223ff4945
doc_id:    81e419e223ff4945
hash match:      no
signature valid: yes
error: AES-GCM authentication failed: ciphertext has been tampered with
TAMPERED
```

One flipped byte — the smallest possible modification — is caught immediately, before any document content is ever returned. `python cli.py tamper-test 81e419e223ff4945 --undo` restores it exactly (the flip is a self-inverse XOR).

### Entropy proof (mathematical, not visual)

```bash
$ curl http://127.0.0.1:5000/api/entropy/81e419e223ff4945
{
  "original":  {"bytes": 5799, "entropy": 6.3535},
  "encrypted": {"bytes": 5799, "entropy": 7.9661},
  "stego":     {"bytes": 4246, "entropy": 6.7537},
  "theoretical_max": 8.0
}
```

The original PDF has structure (repeated bytes, whitespace, text) → entropy 6.35/8.0. After AES-256-GCM encryption, the same bytes are statistically close to random noise → entropy 7.97/8.0. This is a measured property of the actual output bytes, recomputed fresh on every request — not a claim.

---

## 8. CLI reference

All commands run from the project root: `python cli.py <command> [args]`. Global options: `--repo <path>` (default `legal_repo`), `--password <pw>` (only needed if the private key was created with `init --set-password`).

| Command | Purpose | Example |
|---|---|---|
| `init` | Generate the RSA keypair, create repository folders | `python cli.py init` |
| `store <pdf_path>` | Run the full store pipeline on one PDF, print its doc_id | `python cli.py store pdfs/case123.pdf` |
| `retrieve <doc_id> [--out <path>]` | Full retrieve pipeline, writes the recovered PDF, prints VALID/TAMPERED | `python cli.py retrieve 81e419e223ff4945 --out out.pdf` |
| `verify <doc_id>` | Same checks as retrieve, but doesn't write output | `python cli.py verify 81e419e223ff4945` |
| `list [--summary]` | List all stored documents, or per-tier totals only | `python cli.py list --summary` |
| `batch <folder> [--pages 1\|2\|3+] [--limit N]` | Batch-store a folder, staged by page count (1 → 2 → 3+ by default); resumable, disk-checked | `python cli.py batch pdfs` |
| `tamper-test <doc_id> [--undo]` | Dev/demo utility: flip (or restore) one byte of the ciphertext | `python cli.py tamper-test 81e419e223ff4945` |

Exit codes: `verify`/`retrieve` exit `0` on VALID, `1` on TAMPERED — usable in scripts/CI.

---

## 9. Web UI — the proof/demo visualizer

A read-only visualization layer on top of the CLI's existing pipeline — **it adds no new cryptographic logic**; every number it shows comes from a real call into `src/repository.py`, `src/crypto/*`, or `src/stego/lsb.py`.

```bash
python ui/app.py
# then open http://127.0.0.1:5000
```

**Two panels:**

1. **Retrieve & Verify** — enter a doc_id, click "Run Retrieval," and watch the real pipeline unfold live via Server-Sent Events: metadata extraction → AES key unwrap → AES-GCM decrypt → SHA-256 comparison → RSA-PSS signature check → final VALID/TAMPERED verdict. Long values (keys, nonces, signatures) are truncated with a "show full value" toggle; the full SHA-256 hash is always shown in full. If a step is genuinely skipped by the real pipeline's own gating (e.g. the hash comparison when GCM already failed), the UI shows **"not reached"** rather than fabricating a result — this was specifically tested against both a real VALID doc and a real TAMPERED one before being trusted.
2. **Entropy Proof** — bar-chart comparison of Shannon entropy for the real original PDF, the real `.enc` ciphertext, and the real stego PNG, computed fresh from disk on every request.

A cosmetic 300–500ms pause between step-reveal events exists purely for demo pacing — the real pipeline runs the full 5-step retrieve in well under a second (see §10's per-tier averages); this delay does not reflect real processing time and is clearly commented as such in `ui/app.py`.

---

## 10. Batch processing & real performance data

The full corpus (`pdfs/`, 48,294 real Supreme Court judgment PDFs) was processed end-to-end in three page-count-staged passes:

| Tier | Documents | Failures | Total time | Avg time/doc |
|---|---|---|---|---|
| 1-page | 1,213 | 0 | 204.9s | 0.169s |
| 2-page | 3,881 | 0 | 858.9s | 0.221s |
| 3+-page | 41,487 | 0\* | 35,304.3s (9h 48m) | 0.851s |
| **Total** | **46,581** | **0** | **~10h 55m** (incl. ~49 min page-count scan) | — |

\**One transient store failure occurred during the run (`[Errno 22] Invalid argument`), traced to the source file apparently being listed twice by the underlying Drive-mounted filesystem under sustained multi-hour I/O — the document itself was, on investigation, already fully and correctly stored under a different doc_id. Documented in `legal_repo/logs/batch_3+_report.json`'s `investigation_note` field. Net effect: zero documents are missing from the corpus.*

**Reconciliation:** 48,294 discovered − 1,713 page-count failures (genuinely corrupt/empty source PDFs, logged separately in `page_count_failures.json`) = 46,581 expected → **46,581 actually stored**, exact match, confirmed via `list --summary`.

**Why time-per-document climbs by tier (not a bug):** the "3+" bucket spans everything from 3-page to 60+-page judgments, so its average document size is meaningfully larger than the tightly-bounded 1-page and 2-page tiers — AES/RSA/hashing/disk-write time scales with document size, while the stego payload size stays roughly constant regardless of document size. This staged design doubles as the performance benchmark itself.

**Final repository disk usage:**

| | Size |
|---|---|
| `encrypted/` (46,581 files) | 5.47 GB (avg 114.7KB/doc — ciphertext = source size exactly, GCM adds no padding) |
| `stego/` (46,581 files) | 0.21 GB (avg ~4.4KB/image) |
| **Total** | **~5.68 GB** |

Pre-run estimate (with 15% safety margin) was ~6.44GB — the actual run came in under projection. Confirms the cover-image fix from §5 held at full scale.

**Multilingual coverage confirmed in the real corpus:** the source dataset (`judgments.csv`) includes judgments tagged Hindi, Gujarati, Tamil, Marathi, Odia, Malayalam, Telugu, Bengali, Kannada, Punjabi, Assamese, Urdu, Nepali, and more — all processed through the identical byte-level pipeline as English documents, with no special-casing anywhere in the code.

---

## 11. Setup & installation

```bash
# 1. Install dependencies
pip install -r requirements.txt
#   cryptography, pillow, pypdf, click, numpy, tqdm, flask (for the UI)

# 2. Initialize the repository (generates RSA keypair, creates folders)
python cli.py init

# 3. Store a document
python cli.py store path/to/judgment.pdf

# 4. Retrieve and verify it
python cli.py retrieve <doc_id> --out recovered.pdf

# 5. (optional) run the visualization UI
python ui/app.py
# open http://127.0.0.1:5000

# 6. (optional) batch-process a whole folder, staged by page count
python cli.py batch path/to/pdf/folder
```

**Requirements:** Python 3.12+, and the packages listed in `requirements.txt`. No GPU, no ML runtime, no external services — everything runs locally.

**Running from Google Drive (`L:\My Drive\...`):** if the project folder is set to *stream* rather than *mirror*, large files such as the 10 MB `manifest.json` may not be downloaded yet, and the first read can fail with `OSError: [Errno 22] Invalid argument`. Right-click the project folder → *Google Drive → Available offline* to avoid this.

**Web UI notes:** the Flask auto-reloader only runs when `ui/app.py` is started as a normal script (main thread). When launched from an IDE runner or notebook it starts without the reloader instead of failing with `ValueError: signal only works in main thread`. The UI does not take a key password, so it requires a repository whose private key is not password-protected (the default).

---

## 12. Testing / demo checklist

- [x] `init` generates a valid RSA-2048 keypair
- [x] `store` on a single PDF succeeds and produces matching `.enc` + `.png` files
- [x] `retrieve` recovers a **byte-identical** PDF (verified via SHA-256 + `diff`, not just "no errors")
- [x] `tamper-test` followed by `verify` correctly reports ❌ TAMPERED, caught at the AES-GCM auth-tag stage
- [x] `tamper-test --undo` cleanly restores the document for repeat demos
- [x] Multilingual PDFs (confirmed on Hindi/Devanagari, byte-identical, no encoding errors)
- [x] Batch run completes for 1-page → 2-page → 3+-page with per-tier JSON reports
- [x] Resumability: an interrupted batch run skips already-stored documents on restart
- [x] Disk-space pre-check: estimates and warns before a large run
- [x] Full ~48,294-document real corpus run completed (46,581 stored, reconciled exactly)
- [x] Web UI: live step-reveal and entropy proof panel, tested against both VALID and TAMPERED real documents
- [x] A damaged, blanked, or swapped stego image reports ❌ TAMPERED (never a crash), in both the CLI and the UI stream
- [x] A forged `doc_hash` inside the stego bundle is caught by the RSA-PSS signature check
- [x] `store` rejects non-PDF input; malformed doc_ids are rejected before touching the filesystem
- [x] Wrong/missing `--password` on a protected key gives a clean error, not a traceback
- [x] `manifest.json` is written atomically (temp file + swap), so an interrupted write can't corrupt the index

---

## 13. Known limitations & future work

- **Private key at rest:** stored as a plain `.pem` file by default (an optional `init --set-password` flag exists to encrypt it, but this is explicitly a stretch feature, not hardened for production). Future work: hardware security modules, key rotation, password-protection enforced by default.
- **Single RSA keypair for the whole repository:** every document is wrapped/signed under the same keypair. A production system might use per-department or per-document keys with proper key management.
- **No access control layer:** this project proves the cryptographic pipeline works; it does not implement authentication/authorization for who is allowed to call `retrieve`. That's a separate, explicitly out-of-scope concern for this course project.
- **Steganography is a secondary defense, not the primary one.** If an attacker obtains both the `.enc` and `.png` files *and* the RSA private key, the system provides no protection — this is true of any key-based cryptosystem, and is a deliberate, discussed tradeoff, not an oversight.
