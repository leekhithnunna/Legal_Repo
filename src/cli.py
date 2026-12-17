"""CLI entrypoint for the secure & tamper-proof legal judgment repository."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from . import batch as batch_mod
from . import repository


def _paths(ctx) -> repository.RepoPaths:
    return repository.repo_paths(ctx.obj["repo"])


def _require_init(paths: repository.RepoPaths) -> None:
    if not repository.is_initialized(paths):
        raise click.ClickException(f"Repository not initialized at {paths.root}. Run 'init' first.")


@click.group()
@click.option("--repo", default="legal_repo", show_default=True, help="Repository root directory.")
@click.option("--password", default=None, help="Password protecting the RSA private key, if one was set at init.")
@click.pass_context
def cli(ctx, repo, password):
    """Secure & tamper-proof multilingual legal judgment repository."""
    ctx.ensure_object(dict)
    ctx.obj["repo"] = Path(repo)
    ctx.obj["password"] = password


@cli.command()
@click.option("--key-size", default=2048, show_default=True, type=int, help="RSA key size in bits.")
@click.option("--set-password", is_flag=True, help="Prompt to set a password encrypting the private key at rest.")
@click.pass_context
def init(ctx, key_size, set_password):
    """Generate the RSA keypair and set up repository folders."""
    password = None
    if set_password:
        password = click.prompt("Private key password", hide_input=True, confirmation_prompt=True)

    paths = repository.repo_paths(ctx.obj["repo"])
    try:
        repository.init_repository(paths.root, key_size=key_size, password=password)
    except repository.RepositoryError as exc:
        raise click.ClickException(str(exc))

    click.secho(f"Initialized repository at {paths.root}", fg="green")
    click.echo(f"  RSA key size: {key_size} bits")
    click.echo(f"  Private key: {paths.private_key}{' (password-protected)' if password else ''}")
    click.echo(f"  Public key:  {paths.public_key}")


@cli.command()
@click.argument("pdf_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.pass_context
def store(ctx, pdf_path):
    """Encrypt, sign, and conceal PDF_PATH in the repository."""
    paths = _paths(ctx)
    _require_init(paths)
    try:
        doc_id = repository.store_document(paths, pdf_path, private_key_password=ctx.obj["password"])
    except Exception as exc:
        raise click.ClickException(f"Store failed: {exc}")
    click.secho(f"Stored document as doc_id={doc_id}", fg="green")
    click.echo(f"  encrypted: {paths.encrypted / (doc_id + '.enc')}")
    click.echo(f"  stego:     {paths.stego / (doc_id + '.png')}")


def _print_verification(result: repository.VerificationResult) -> None:
    click.echo(f"doc_id:    {result.doc_id}")
    click.echo(f"filename:  {result.filename}")
    click.echo(f"timestamp: {result.timestamp}")
    click.echo(f"hash match:      {'yes' if result.hash_match else 'no'}")
    click.echo(f"signature valid: {'yes' if result.signature_valid else 'no'}")
    if result.error:
        click.echo(f"error: {result.error}")
    if result.valid:
        click.secho("VALID", fg="green", bold=True)
    else:
        click.secho("TAMPERED", fg="red", bold=True)


@cli.command()
@click.argument("doc_id")
@click.pass_context
def verify(ctx, doc_id):
    """Verify DOC_ID's integrity and signature without writing output."""
    paths = _paths(ctx)
    _require_init(paths)
    try:
        result = repository.verify_document(paths, doc_id, private_key_password=ctx.obj["password"])
    except repository.RepositoryError as exc:
        raise click.ClickException(str(exc))
    _print_verification(result)
    sys.exit(0 if result.valid else 1)


@cli.command()
@click.argument("doc_id")
@click.option("--out", "out_path", type=click.Path(path_type=Path), default=None, help="Output path for the recovered PDF.")
@click.pass_context
def retrieve(ctx, doc_id, out_path):
    """Extract, unwrap, decrypt, and verify DOC_ID; write the recovered PDF."""
    paths = _paths(ctx)
    _require_init(paths)
    try:
        result = repository.retrieve_document(paths, doc_id, out_path=out_path, private_key_password=ctx.obj["password"])
    except repository.RepositoryError as exc:
        raise click.ClickException(str(exc))
    _print_verification(result)
    if result.recovered_pdf is not None:
        written = out_path or (paths.recovered / f"{doc_id}_recovered.pdf")
        click.echo(f"recovered: {written}")
    sys.exit(0 if result.valid else 1)


@cli.command(name="list")
@click.option("--summary", is_flag=True, help="Show per-batch-tier totals instead of per-document rows.")
@click.pass_context
def list_cmd(ctx, summary):
    """List all doc_ids in the repository with metadata."""
    paths = _paths(ctx)
    _require_init(paths)
    manifest = repository.list_documents(paths)
    if not manifest:
        click.echo("Repository is empty.")
        return

    if summary:
        from collections import Counter

        counts = Counter(meta.get("batch") or "manual" for meta in manifest.values())
        for tier in (*batch_mod.PAGE_BUCKETS, "manual"):
            if tier in counts:
                click.echo(f"  {tier:>6s} : {counts.pop(tier)} document(s)")
        for tier, n in counts.items():
            click.echo(f"  {tier:>6s} : {n} document(s)")
        click.echo(f"  total  : {len(manifest)} document(s)")
        return

    for doc_id, meta in sorted(manifest.items(), key=lambda kv: kv[1].get("timestamp", "")):
        click.echo(
            f"{doc_id}  {meta.get('timestamp', ''):25s}  pages={str(meta.get('page_count')):>3s}  "
            f"batch={meta.get('batch') or '-':6s}  {meta.get('filename', '')}"
        )
    click.echo(f"\n{len(manifest)} document(s).")


@cli.command()
@click.argument("folder", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option(
    "--pages",
    type=click.Choice(["1", "2", "3+"]),
    default=None,
    help="Only process PDFs with this page count. Default: run all three passes in order (1, 2, 3+).",
)
@click.option("--limit", type=int, default=None, help="Cap the number of PDFs processed per pass.")
@click.option("--force", is_flag=True, help="Proceed even if the disk-space estimate exceeds free space.")
@click.option("--skip-disk-check", is_flag=True, help="Skip the pre-run disk-space estimate entirely.")
@click.pass_context
def batch(ctx, folder, pages, limit, force, skip_disk_check):
    """Batch-store PDFs from FOLDER, staged by page count (1, then 2, then 3+)."""
    paths = _paths(ctx)
    _require_init(paths)

    click.echo(f"Scanning {folder} ...")
    pdf_paths = batch_mod.discover_pdfs(folder)
    click.echo(f"Found {len(pdf_paths)} PDF(s).")

    already_processed = batch_mod.already_processed_filenames(paths)
    click.echo("Reading page counts ...")
    buckets, failures, skipped = batch_mod.classify_pdfs(pdf_paths, already_processed)

    if skipped:
        click.echo(f"Skipping {len(skipped)} PDF(s) already present in manifest.json (resumed run).")
    if failures:
        click.secho(f"{len(failures)} PDF(s) failed page-count inspection and will be skipped.", fg="yellow")

    todo = [p for bucket in buckets.values() for p in bucket]
    if not skip_disk_check and todo:
        estimate = batch_mod.estimate_disk_requirement(paths, todo)
        click.echo(
            f"\nDisk estimate: {estimate['count']} doc(s), "
            f"~{estimate['total_source_bytes'] / 1e9:.2f} GB ciphertext + "
            f"~{estimate['count'] * estimate['stego_est_bytes'] / 1e9:.2f} GB stego "
            f"= ~{estimate['projected_bytes'] / 1e9:.2f} GB projected (incl. margin); "
            f"{estimate['free_bytes'] / 1e9:.2f} GB free at {paths.root}"
        )
        if not estimate["sufficient"]:
            if not force:
                raise click.ClickException(
                    "Projected disk usage exceeds free space. Free up space, or pass --force to proceed anyway, "
                    "or --skip-disk-check to bypass this estimate."
                )
            click.secho("Proceeding despite insufficient free-space estimate (--force).", fg="yellow")

    order = [pages] if pages else list(batch_mod.PAGE_BUCKETS)
    for bucket_label in order:
        docs = buckets.get(bucket_label, [])
        click.echo(f"\n=== Batch '{bucket_label}-page' : {len(docs)} document(s) ===")
        if not docs:
            continue

        try:
            report = batch_mod.run_batch(
                paths,
                docs,
                batch_label=bucket_label,
                private_key_password=ctx.obj["password"],
                limit=limit,
            )
        except repository.KeyLoadError as exc:
            raise click.ClickException(str(exc))
        click.echo(
            f"  processed={report['processed']} failed={report['failed']} "
            f"total={report['total_seconds']:.2f}s avg={report['avg_seconds_per_doc']:.3f}s/doc"
        )
        click.echo(f"  report: {paths.logs / f'batch_{bucket_label}_report.json'}")

    if failures:
        fail_path = paths.logs / "page_count_failures.json"
        fail_path.write_text(json.dumps(failures, indent=2, ensure_ascii=False), encoding="utf-8")
        click.echo(f"  page-count failures logged: {fail_path}")


@cli.command(name="tamper-test")
@click.argument("doc_id")
@click.option("--undo", is_flag=True, help="Restore the byte flipped by a prior tamper-test (XOR is self-inverse).")
@click.pass_context
def tamper_test(ctx, doc_id, undo):
    """Dev utility: flip a byte in DOC_ID's ciphertext to prove tamper detection works.

    The same XOR flip applied a second time (--undo) restores the original
    byte exactly, so a doc_id can be tampered and un-tampered repeatedly
    for a repeatable demo without re-storing under a new doc_id.
    """
    paths = _paths(ctx)
    _require_init(paths)
    try:
        repository.tamper_document(paths, doc_id)
    except repository.RepositoryError as exc:
        raise click.ClickException(str(exc))
    if undo:
        click.secho(f"Restored encrypted/{doc_id}.enc (un-flipped first byte).", fg="green")
        click.echo("Run 'verify' on this doc_id to confirm it reports VALID again.")
    else:
        click.secho(f"Tampered with encrypted/{doc_id}.enc (flipped first byte).", fg="yellow")
        click.echo("Run 'verify' on this doc_id to confirm tamper detection, then 'tamper-test <doc_id> --undo' to restore it.")


if __name__ == "__main__":
    cli()
