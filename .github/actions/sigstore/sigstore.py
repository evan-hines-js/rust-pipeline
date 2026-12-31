"""Brokkr's Sigstore instance, as every signer and verifier on it uses it:
the one place that names an organization's issuer and a signer's identity,
writes the signing config, signs an image, and verifies an attestation.

Brokkr is GitHub's private Sigstore for its runs: Fulcio issues a job's
certificate for its organization's token issuer, `{origin}/oidc/{org}`, to
the subject `{origin}/{job_workflow_ref}`, the workflow whose job signed
(`OWNER/REPO/.github/workflows/FILE@REF`, the repository as its host spells
it). A verifier keys on both:

  issuer    exactly one organization's, by its name: never a pattern
  signer    one reusable workflow, OWNER/REPO/.github/workflows/FILE, at a
            full ref (refs/heads/..., refs/tags/...) or a commit, and
            nothing after it

and then on the provenance it verified: an SLSA v1 statement about the
subject's digest, built by that signer, for the calling run's repository,
workflow file and ref. The certificate says which workflow signed; the
statement says whose run called it.

Usage:
  sigstore.py verify --origin O --organization ORG --signer OWNER/REPO/.github/workflows/FILE
                     --repository OWNER/REPO --workflow .github/workflows/FILE --ref REF [--ref REF]
                     SUBJECT [--bundle BUNDLE]
      SUBJECT is an image by digest (REPOSITORY@sha256:HEX), whose
      attestations cosign reads from its registry, or a file, whose
      attestation is BUNDLE (the Sigstore bundle actions/attest wrote).
      Each --ref is one ref the calling run may have been on, exactly.
  sigstore.py sign --origin O IMAGE
      cosign signs IMAGE (REPOSITORY@sha256:HEX) keyless through Brokkr's
      Fulcio, Rekor and timestamp authority, the job's ID token for the
      certificate (`permissions: id-token: write`).

Both need RUNNER_TEMP (where Brokkr's trusted root is kept for the job) and
stock cosign and curl on PATH. A registry's CA is read where Buildah reads
it ($REGISTRY_CERTS, /etc/containers/certs.d by default).

The pipeline's sign and verify actions carry copies of this file
(rust_pipeline.py SHARED); any other verifier on Brokkr runs or imports it.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

PROVENANCE = "https://slsa.dev/provenance/v1"
# Any time before the instance's keys were made: when the signing config's
# services start.
SINCE = "2020-01-01T00:00:00Z"
ORIGIN = re.compile(r"https://[a-z0-9.-]+(?::[0-9]+)?")
ORGANIZATION = re.compile(r"[a-z0-9][a-z0-9-]*")
NAME = r"[A-Za-z0-9_][A-Za-z0-9._-]*"
REPOSITORY = re.compile(rf"{NAME}/{NAME}")
WORKFLOW = re.compile(rf"\.github/workflows/{NAME}\.ya?ml")
SIGNER = re.compile(rf"{NAME}/{NAME}/\.github/workflows/{NAME}\.ya?ml")
# A full ref, as GitHub's job_workflow_ref and GITHUB_REF write it.
REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9._/+-]+")
COMMIT = re.compile(r"[0-9a-f]{40}")
IMAGE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}")


class Refused(Exception):
    """What does not verify, or cannot be asked: it says what and why."""


def _named(pattern, value, what):
    if not isinstance(value, str) or not pattern.fullmatch(value) or ".." in value:
        raise Refused(f"not {what}: {value!r}")
    return value


def origin_of(origin):
    """Brokkr's origin, https://host[:port], with no trailing slash."""
    return _named(ORIGIN, (origin or "").rstrip("/"), "a Brokkr origin (https://host)")


def issuer(origin, organization):
    """The organization's job token issuer, as Brokkr's tokens and Fulcio's
    certificates name it: one organization, by its name."""
    return f"{origin_of(origin)}/oidc/{_named(ORGANIZATION, organization, 'an organization')}"


def identity(origin, signer, ref):
    """The certificate subject Fulcio writes for a job of `signer` at `ref`,
    a full ref or a commit: `{origin}/{signer}@{ref}`."""
    _named(SIGNER, signer, "a reusable workflow, OWNER/REPO/.github/workflows/FILE")
    if not (REF.fullmatch(ref or "") or COMMIT.fullmatch(ref or "")) or ".." in ref:
        raise Refused(f"not a full ref or a commit: {ref!r}")
    return f"{origin_of(origin)}/{signer}@{ref}"


def identity_pattern(origin, signer):
    """A regular expression for cosign's --certificate-identity-regexp: the
    subject of a job of `signer` at any full ref or commit, and nothing else.
    Anchored at both ends; the repository as its host spells it."""
    _named(SIGNER, signer, "a reusable workflow, OWNER/REPO/.github/workflows/FILE")
    return "^" + re.escape(f"{origin_of(origin)}/{signer}@") + r"(refs/(heads|tags)/[^@\s]+|[0-9a-f]{40})$"


def signing_config(origin):
    """The signing config (v0.2) of Brokkr's instance: its Fulcio, Rekor v1
    (any one) and timestamp authority (exactly one), under Brokkr's host, as
    `cosign signing-config create` writes it."""
    host = origin_of(origin).split("://", 1)[1]

    def service(url):
        return {"url": url, "majorApiVersion": 1, "validFor": {"start": SINCE}, "operator": host}
    return {"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
            "caUrls": [service(f"https://fulcio.{host}")],
            "rekorTlogUrls": [service(f"https://rekor.{host}")],
            "rekorTlogConfig": {"selector": "ANY"},
            "tsaUrls": [service(f"https://timestamp.{host}/api/v1/timestamp")],
            "tsaConfig": {"selector": "EXACT", "count": 1}}


def attestation_command(cosign, origin, organization, signer, root, subject, bundle=None, registry_ca=None):
    """The one cosign command that verifies provenance: against Brokkr's
    trusted root `root`, one organization's issuer, the signer at a full
    ref, the timestamp authority's signed time and no transparency log
    (provenance is not logged)."""
    checks = ["--type", "slsaprovenance1", "--trusted-root", str(root),
              "--certificate-oidc-issuer", issuer(origin, organization),
              "--certificate-identity-regexp", identity_pattern(origin, signer),
              "--rekor-threshold", "0", "--timestamp-threshold", "1", "--insecure-ignore-sct"]
    if bundle is not None:
        return [cosign, "verify-blob-attestation", *checks, "--bundle", str(bundle), str(subject)]
    _named(IMAGE, subject, "an image by digest (REPOSITORY@sha256:HEX)")
    registry = ["--registry-cacert", str(registry_ca)] if registry_ca else []
    return [cosign, "verify-attestation", *checks, *registry, subject]


def signature_command(cosign, origin, organization, signer, ref, root, image, registry_ca=None):
    """The one cosign command that verifies an image's signature as
    admission does: the exact identity of `signer` at `ref`, logged in
    Brokkr's Rekor."""
    _named(IMAGE, image, "an image by digest (REPOSITORY@sha256:HEX)")
    registry = ["--registry-cacert", str(registry_ca)] if registry_ca else []
    return [cosign, "verify", "--trusted-root", str(root),
            "--certificate-oidc-issuer", issuer(origin, organization),
            "--certificate-identity", identity(origin, signer, ref),
            "--insecure-ignore-sct", *registry, image]


def statements(text):
    """Every in-toto statement in what cosign verified: the envelopes
    `cosign verify-attestation` prints, one a line, or a Sigstore bundle."""
    found = []
    for line in text.splitlines():
        if not line.strip():
            continue
        value = json.loads(line)
        envelope = value.get("dsseEnvelope", value)
        if "payload" in envelope:
            value = json.loads(base64.b64decode(envelope["payload"]))
        found.append(value)
    return found


def _said(statement):
    """What a statement says, for comparing and for saying why not."""
    predicate = statement.get("predicate") or {}
    workflow = ((predicate.get("buildDefinition") or {}).get("externalParameters") or {}).get("workflow") or {}
    return {"type": statement.get("predicateType"),
            "digests": sorted(str((s.get("digest") or {}).get("sha256")) for s in statement.get("subject") or []),
            "builder": ((predicate.get("runDetails") or {}).get("builder") or {}).get("id"),
            "repository": workflow.get("repository"), "path": workflow.get("path"), "ref": workflow.get("ref")}


def expectation(origin, signer, repository, workflow, refs):
    """What the provenance must say of the calling run, each part refused
    unless it is one exact name: the repository's URL under Brokkr's
    origin, the workflow file and the refs."""
    identity_pattern(origin, signer)
    if not refs:
        raise Refused("no ref the calling run may have been on")
    return {"repository": f"{origin_of(origin)}/{_named(REPOSITORY, repository, 'a repository, OWNER/REPO')}",
            "path": _named(WORKFLOW, workflow, "a workflow file, .github/workflows/FILE"),
            "refs": sorted(_named(REF, ref, "a full ref") for ref in refs)}


def check(text, origin, signer, repository, workflow, refs, digest):
    """The statement among those cosign verified (`text`) that is SLSA v1
    provenance of `digest` (hex sha256), built by `signer` at a full ref,
    for `repository`'s run of `workflow` on one of `refs`; refused if none
    is. The repository compares as the host does, ignoring case."""
    expected = expectation(origin, signer, repository, workflow, refs)
    builder = re.compile(identity_pattern(origin, signer))
    seen = []
    for statement in statements(text):
        said = _said(statement)
        if (said["type"] == PROVENANCE and digest in said["digests"]
                and builder.match(str(said["builder"]))
                and str(said["repository"]).lower() == expected["repository"].lower()
                and said["path"] == workflow and said["ref"] in refs):
            return said
        seen.append(said)
    raise Refused(f"no verified provenance of sha256:{digest} built by {signer} says {expected}: "
                  f"it says {seen or 'nothing'}")


def trusted_root(origin, directory):
    """Brokkr's trusted root, fetched once a job into `directory`."""
    root = Path(directory) / "sigstore-trusted-root.json"
    if not root.is_file() or not root.stat().st_size:
        part = root.with_suffix(".part")
        subprocess.run(["curl", "--retry", os.environ.get("HTTP_RETRIES", "3"), "--retry-connrefused",
                        "--retry-all-errors", "--proto", "=https", "--tlsv1.2", "-fsS", "-o", str(part),
                        f"{origin_of(origin)}/sigstore/trusted_root.json"], check=True)
        part.replace(root)
    return root


def registry_ca(image):
    """The CA of the image's registry, where Buildah reads it, if any."""
    found = Path(os.environ.get("REGISTRY_CERTS", "/etc/containers/certs.d")) / image.split("/", 1)[0] / "ca.crt"
    return found if found.is_file() else None


def verify(origin, organization, signer, repository, workflow, refs, subject, bundle=None):
    """Verify `subject` as signed by `signer` with a token of `organization`
    for `repository`'s run of `workflow` on one of `refs`; what it said."""
    temp = os.environ["RUNNER_TEMP"]
    if bundle is None:
        _named(IMAGE, subject, "an image by digest (REPOSITORY@sha256:HEX), and no bundle")
        digest = subject.rsplit("@sha256:", 1)[1]
    else:
        if not Path(subject).is_file():
            raise Refused(f"no file {subject} to verify")
        digest = hashlib.sha256(Path(subject).read_bytes()).hexdigest()
    # Every input refused before anything is fetched or run.
    issuer(origin, organization)
    expectation(origin, signer, repository, workflow, refs)
    command = attestation_command("cosign", origin, organization, signer, trusted_root(origin, temp), subject,
                                  bundle, None if bundle is not None else registry_ca(subject))
    done = subprocess.run(command, stdout=subprocess.PIPE, text=True)
    if done.returncode:
        raise Refused(f"cosign refused {subject}'s provenance for {signer} under "
                      f"{issuer(origin, organization)} (exit {done.returncode})")
    verified = Path(bundle).read_text() if bundle is not None else done.stdout
    return check(verified, origin, signer, repository, workflow, refs, digest)


def sign(origin, image):
    """cosign sign `image` keyless through Brokkr's three services, checking
    what comes back against its trusted root; the bundle goes to the
    registry as a referrer of the image."""
    _named(IMAGE, image, "an image by digest (REPOSITORY@sha256:HEX)")
    temp = Path(os.environ["RUNNER_TEMP"])
    root = trusted_root(origin, temp)
    config = temp / "sigstore-signing-config.json"
    config.write_text(json.dumps(signing_config(origin), indent=2) + "\n")
    ca = registry_ca(image)
    subprocess.run(["cosign", "sign", "--yes", "--signing-config", str(config), "--trusted-root", str(root),
                    *(["--registry-cacert", str(ca)] if ca else []), image], check=True)


def main(argv):
    parser = argparse.ArgumentParser(prog="sigstore.py", description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    verifying = commands.add_parser("verify")
    for name in ("origin", "organization", "signer", "repository", "workflow"):
        verifying.add_argument(f"--{name}", required=True)
    verifying.add_argument("--ref", action="append", required=True)
    verifying.add_argument("--bundle")
    verifying.add_argument("subject")
    signing = commands.add_parser("sign")
    signing.add_argument("--origin", required=True)
    signing.add_argument("image")
    args = parser.parse_args(argv)
    try:
        if args.command == "sign":
            sign(args.origin, args.image)
            print(f"{args.image}: signed through {origin_of(args.origin)}'s Fulcio, Rekor and timestamp authority")
            return
        said = verify(args.origin, args.organization, args.signer, args.repository, args.workflow, args.ref,
                      args.subject, args.bundle)
        print(f"{args.subject}: signed by {said['builder']} under {issuer(args.origin, args.organization)} "
              f"for {said['repository']} {said['path']} at {said['ref']}")
    except (Refused, subprocess.CalledProcessError) as refused:
        raise SystemExit(f"sigstore.py {args.command}: {refused}") from refused


if __name__ == "__main__":
    main(sys.argv[1:])
