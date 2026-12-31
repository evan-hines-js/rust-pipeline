"""The one signer and verifier (.github/actions/sigstore/sigstore.py), against a
stand-in cosign that checks a certificate's issuer and subject the way
cosign does and a stand-in curl: every way a signature or its provenance
can be someone else's is refused, and the one right one is taken. Also:
nothing else in the repository builds an issuer, an identity or a cosign
verification of its own."""
import ast
import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/actions/sigstore/sigstore.py"
spec = importlib.util.spec_from_file_location("sigstore_under_test", SCRIPT)
sigstore = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sigstore)

ORIGIN = "https://brokkr.test"
SIGNER = "SHOP/platform/.github/workflows/app-image.yml"
DIGEST = "d" * 64
IMAGE = f"registry.test:5443/shop/catalog@sha256:{DIGEST}"
RIGHT = {"issuer": f"{ORIGIN}/oidc/private", "subject": f"{ORIGIN}/{SIGNER}@refs/tags/v1"}
ASKED = ["--origin", ORIGIN, "--organization", "private", "--signer", SIGNER, "--repository", "SHOP/catalog",
         "--workflow", ".github/workflows/release.yml", "--ref", "refs/heads/main"]

# Cosign as it judges a certificate: the issuer exactly, the subject by the
# regular expression (Go's RE2, which these patterns read the same in), and
# for an image prints every verified envelope, one a line; nothing printed
# for a blob. What the certificate says is the fixture's.
COSIGN = """#!/usr/bin/env python3
import json, os, re, sys
args = sys.argv[1:]
with open(os.environ["LOG"], "a") as log:
    print("cosign " + " ".join(args), file=log)
flag = lambda name: args[args.index(name) + 1] if name in args else None
if args[0] == "sign":
    sys.exit(0)
certificate = json.load(open(os.path.join(os.environ["FIXTURES"], "certificate.json")))
if flag("--certificate-oidc-issuer") != certificate["issuer"] \\
        or not re.search(flag("--certificate-identity-regexp"), certificate["subject"]):
    sys.exit("Error: none of the expected identities matched what was in the certificate")
if args[0] == "verify-attestation":
    sys.stdout.write(open(os.path.join(os.environ["FIXTURES"], "envelopes")).read())
"""
CURL = """#!/bin/sh
echo "curl $*" >> "$LOG"
out=$(printf '%s\\n' "$@" | sed -n '/^-o$/{n;p;}')
echo '{}' > "$out"
"""


def statement(digest=DIGEST, repository="shop/catalog", path=".github/workflows/release.yml", ref="refs/heads/main",
              builder=f"{ORIGIN}/{SIGNER}@refs/tags/v1", kind=sigstore.PROVENANCE):
    """An SLSA v1 statement as .github/actions/provenance/predicate.py writes it."""
    return {"_type": "https://in-toto.io/Statement/v1", "predicateType": kind,
            "subject": [{"name": "registry.test:5443/shop/catalog", "digest": {"sha256": digest}}],
            "predicate": {"buildDefinition": {"externalParameters": {"workflow": {
                "repository": f"{ORIGIN}/{repository}", "path": path, "ref": ref}}},
                "runDetails": {"builder": {"id": builder}}}}


def envelope(value):
    return {"payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(value).encode()).decode(), "signatures": []}


class Verifier(unittest.TestCase):
    def setUp(self):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.tmp = Path(made.name)
        self.bin, self.fixtures = self.tmp / "bin", self.tmp / "fixtures"
        self.bin.mkdir()
        self.fixtures.mkdir()
        for name, body in (("cosign", COSIGN), ("curl", CURL)):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        self.log = self.tmp / "log"
        self.env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "LOG": str(self.log),
                    "FIXTURES": str(self.fixtures), "RUNNER_TEMP": str(self.tmp),
                    "REGISTRY_CERTS": str(self.tmp / "certs")}

    def run_it(self, *argv):
        return subprocess.run(["python3", "-B", str(SCRIPT), *argv], env=self.env, capture_output=True, text=True)

    def image(self, certificate=RIGHT, statements=(statement(),), asked=ASKED, image=IMAGE):
        """Verify an image whose certificate and verified envelopes are these."""
        (self.fixtures / "certificate.json").write_text(json.dumps(certificate))
        (self.fixtures / "envelopes").write_text("".join(json.dumps(envelope(s)) + "\n" for s in statements))
        return self.run_it("verify", *asked, image)

    def file(self, certificate=RIGHT, value=statement, content=b"war", asked=ASKED):
        """Verify a file, its bundle holding the statement `value(digest)`."""
        (self.fixtures / "certificate.json").write_text(json.dumps(certificate))
        (self.tmp / "app.war").write_bytes(content)
        digest = hashlib.sha256(b"war").hexdigest()
        (self.tmp / "app.war.sigstore.json").write_text(json.dumps({"dsseEnvelope": envelope(value(digest))}))
        return self.run_it("verify", *asked, "--bundle", str(self.tmp / "app.war.sigstore.json"),
                           str(self.tmp / "app.war"))

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def refused(self, done, why):
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertRegex(done.stderr, why)

    def test_the_right_image_is_taken_with_the_one_set_of_flags(self):
        (self.tmp / "certs/registry.test:5443").mkdir(parents=True)
        (self.tmp / "certs/registry.test:5443/ca.crt").write_text("CA")
        done = self.image()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"{IMAGE}: signed by {ORIGIN}/{SIGNER}@refs/tags/v1 under {ORIGIN}/oidc/private", done.stdout)
        curl, cosign = self.calls()
        self.assertTrue(curl.endswith(f" {ORIGIN}/sigstore/trusted_root.json"), curl)
        self.assertIn("--proto =https", curl)
        root = self.tmp / "sigstore-trusted-root.json"
        self.assertEqual(cosign, " ".join([
            "cosign verify-attestation --type slsaprovenance1 --trusted-root", str(root),
            "--certificate-oidc-issuer", f"{ORIGIN}/oidc/private",
            "--certificate-identity-regexp", sigstore.identity_pattern(ORIGIN, SIGNER),
            "--rekor-threshold 0 --timestamp-threshold 1 --insecure-ignore-sct",
            "--registry-cacert", str(self.tmp / "certs/registry.test:5443/ca.crt"), IMAGE]))
        # The root is fetched once a job.
        self.assertEqual(self.image().returncode, 0)
        self.assertEqual(sum(line.startswith("curl ") for line in self.calls()), 1)

    def test_the_right_file_is_taken_from_its_bundle(self):
        done = self.file()
        self.assertEqual(done.returncode, 0, done.stderr)
        (_, cosign) = self.calls()
        self.assertTrue(cosign.startswith("cosign verify-blob-attestation --type slsaprovenance1 "), cosign)
        self.assertTrue(cosign.endswith(f" --bundle {self.tmp}/app.war.sigstore.json {self.tmp}/app.war"), cosign)

    def test_another_organizations_issuer_is_refused(self):
        self.refused(self.image(certificate={**RIGHT, "issuer": f"{ORIGIN}/oidc/public"}), "cosign refused")
        self.refused(self.file(certificate={**RIGHT, "issuer": f"{ORIGIN}/oidc/public"}), "cosign refused")
        self.refused(self.image(certificate={**RIGHT, "issuer": f"https://elsewhere.test/oidc/private"}),
                     "cosign refused")

    def test_another_signer_or_a_signer_at_no_full_ref_is_refused(self):
        for subject in (f"{ORIGIN}/SHOP/platform/.github/workflows/images.yml@refs/tags/v1",
                        f"{ORIGIN}/SHOP/catalog/.github/workflows/app-image.yml@refs/tags/v1",
                        f"{ORIGIN}/SHOP/platform/.github/workflows/app-image.yml.evil.yml@refs/tags/v1",
                        f"https://elsewhere.test/{SIGNER}@refs/tags/v1",
                        f"https://elsewhere.test/{ORIGIN}/{SIGNER}@refs/tags/v1",
                        f"{ORIGIN}/{SIGNER}@v1", f"{ORIGIN}/{SIGNER}", f"{ORIGIN}/{SIGNER}@refs/pull/1/merge",
                        f"{ORIGIN}/{SIGNER}@refs/heads/x@refs/tags/v1"):
            with self.subTest(subject=subject):
                self.refused(self.image(certificate={**RIGHT, "subject": subject}), "cosign refused")
        for subject in (f"{ORIGIN}/{SIGNER}@refs/heads/main", f"{ORIGIN}/{SIGNER}@" + "a" * 40):
            with self.subTest(subject=subject):
                done = self.image(certificate={**RIGHT, "subject": subject})
                self.assertEqual(done.returncode, 0, done.stderr)

    def test_another_ref_workflow_repository_or_digest_in_the_provenance_is_refused(self):
        for wrong in ({"ref": "refs/heads/feature"}, {"ref": "refs/tags/v1"},
                      {"path": ".github/workflows/other.yml"}, {"repository": "shop/orders"},
                      {"digest": "f" * 64}, {"builder": f"{ORIGIN}/SHOP/platform/.github/workflows/images.yml@refs/tags/v1"},
                      {"builder": f"{ORIGIN}/{SIGNER}@v1"}, {"kind": "https://example.test/x"}):
            with self.subTest(wrong=wrong):
                self.refused(self.image(statements=(statement(**wrong),)), "no verified provenance of sha256:d+")
                self.refused(self.file(value=lambda digest: statement(**{"digest": digest, **wrong})),
                             "no verified provenance of sha256:")
        self.refused(self.image(statements=()), "it says nothing")
        # A file other than the one the bundle is about.
        self.refused(self.file(content=b"other"), "no verified provenance")

    def test_one_right_statement_among_others_is_enough_and_the_host_spelling_is_one_repository(self):
        done = self.image(statements=(statement(ref="refs/heads/x"), statement(repository="SHOP/catalog")))
        self.assertEqual(done.returncode, 0, done.stderr)
        # Each ref the run may have been on, exactly.
        asked = [*ASKED[:-2], "--ref", "refs/tags/v1", "--ref", "refs/heads/main"]
        self.assertEqual(self.image(statements=(statement(ref="refs/tags/v1"),), asked=asked).returncode, 0)

    def test_patterns_and_partial_names_are_refused_before_anything_runs(self):
        def ask(**changed):
            pairs = list(zip(ASKED[::2], ASKED[1::2]))
            return [f"{flag}={changed.get(flag[2:], value)}" for flag, value in pairs]
        for changed in ({"organization": "*"}, {"organization": "pri*"}, {"organization": "a/b"},
                        {"organization": "-x"}, {"organization": ""}, {"organization": "Private"},
                        {"signer": "SHOP/platform/.github/workflows/*.yml"},
                        {"signer": f"{SIGNER}@refs/tags/v1"}, {"signer": ".github/workflows/app-image.yml"},
                        {"signer": "SHOP/../.github/workflows/app-image.yml"},
                        {"repository": "SHOP/*"}, {"repository": "SHOP"}, {"workflow": "release.yml"},
                        {"ref": "main"}, {"ref": "refs/heads/*"}, {"ref": "refs/heads/a..b"},
                        {"origin": "http://brokkr.test"}, {"origin": "https://brokkr.test/x"}):
            with self.subTest(changed=changed):
                done = self.image(asked=ask(**changed))
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("sigstore.py verify: not ", done.stderr)
                self.assertEqual(self.calls(), [])
        for image in ("registry.test/shop/catalog:v1", "registry.test/shop/catalog@sha256:abc"):
            done = self.image(image=image)
            self.assertIn("not an image by digest", done.stderr)
            self.assertEqual(self.calls(), [])

    def test_the_signer_pattern_takes_a_full_ref_or_commit_of_one_workflow_and_nothing_else(self):
        pattern = re.compile(sigstore.identity_pattern("https://brokkr.example", "evan-hines-js/rust-pipeline/.github/workflows/rust.yml"))
        for san in ("https://brokkr.example/evan-hines-js/rust-pipeline/.github/workflows/rust.yml@" + "a" * 40,
                    "https://brokkr.example/evan-hines-js/rust-pipeline/.github/workflows/rust.yml@refs/tags/v1"):
            self.assertRegex(san, pattern)
        for san in ("https://brokkr.example/evan-hines-js/rust-pipeline/.github/workflows/rust.yml",
                    "https://brokkr.example/evan-hines-js/rust-pipeline/.github/workflows/rust.yml@main",
                    "https://brokkr.example/evan-hines-js/rust-pipeline/.github/workflows/rust.yml.evil.yml@" + "a" * 40,
                    "https://brokkr.example/evan-hines-js/rust-pipelinex/.github/workflows/rust.yml@" + "a" * 40,
                    "https://brokkrXexample/evan-hines-js/rust-pipeline/.github/workflows/rust.yml@" + "a" * 40,
                    "https://evil.example/https://brokkr.example/evan-hines-js/rust-pipeline/.github/workflows/rust.yml@refs/tags/v1",
                    "https://brokkr.example/pipelines/rust/.github/workflows/rust.yml@refs/tags/v1",
                    "https://brokkr.example/TEAM/product/.github/workflows/release.yml@refs/heads/main",
                    "https://brokkr.example/evan-hines-js/rust-pipeline/.github/workflows/rust.yml@refs/heads/x@refs/tags/v1"):
            self.assertNotRegex(san, pattern)

    def test_the_exact_identity_is_the_signer_at_one_full_ref(self):
        self.assertEqual(sigstore.identity(ORIGIN + "/", SIGNER, "refs/tags/v1"), f"{ORIGIN}/{SIGNER}@refs/tags/v1")
        for ref in ("v1", "main", "refs/heads/*", "refs/heads/a..b", ""):
            with self.subTest(ref=ref), self.assertRaises(sigstore.Refused):
                sigstore.identity(ORIGIN, SIGNER, ref)

    def test_the_signature_command_is_the_exact_identity_logged_in_rekor(self):
        argv = sigstore.signature_command("cosign", ORIGIN, "private", SIGNER, "refs/tags/v1", "root.json", IMAGE)
        self.assertEqual(argv, ["cosign", "verify", "--trusted-root", "root.json",
                                "--certificate-oidc-issuer", f"{ORIGIN}/oidc/private",
                                "--certificate-identity", f"{ORIGIN}/{SIGNER}@refs/tags/v1",
                                "--insecure-ignore-sct", IMAGE])


class Sign(unittest.TestCase):
    """sign: stock cosign through Brokkr's three services, named by the one
    signing config, checking what came back against Brokkr's trusted root."""

    def setUp(self):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.tmp = Path(made.name)
        (self.tmp / "bin").mkdir()
        for name, body in (("cosign", COSIGN), ("curl", CURL)):
            (self.tmp / "bin" / name).write_text(body)
            (self.tmp / "bin" / name).chmod(0o755)
        self.env = {**os.environ, "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}", "LOG": str(self.tmp / "log"),
                    "RUNNER_TEMP": str(self.tmp), "REGISTRY_CERTS": str(self.tmp / "certs")}

    def sign(self, image):
        return subprocess.run(["python3", "-B", str(SCRIPT), "sign", "--origin", ORIGIN + "/", image], env=self.env,
                              capture_output=True, text=True)

    def test_cosign_signs_through_brokkrs_three_services_and_checks_against_its_root(self):
        done = self.sign(IMAGE)
        self.assertEqual(done.returncode, 0, done.stderr)
        curl, cosign = (self.tmp / "log").read_text().splitlines()
        self.assertTrue(curl.endswith(f" {ORIGIN}/sigstore/trusted_root.json"))
        self.assertEqual(cosign, f"cosign sign --yes --signing-config {self.tmp}/sigstore-signing-config.json "
                                 f"--trusted-root {self.tmp}/sigstore-trusted-root.json {IMAGE}")
        written = json.loads((self.tmp / "sigstore-signing-config.json").read_text())
        self.assertEqual(written, sigstore.signing_config(ORIGIN))
        self.assertEqual([u["url"] for u in written["caUrls"]], ["https://fulcio.brokkr.test"])
        self.assertEqual([u["url"] for u in written["rekorTlogUrls"]], ["https://rekor.brokkr.test"])
        self.assertEqual([u["url"] for u in written["tsaUrls"]], ["https://timestamp.brokkr.test/api/v1/timestamp"])
        self.assertEqual((written["rekorTlogConfig"], written["tsaConfig"]),
                         ({"selector": "ANY"}, {"selector": "EXACT", "count": 1}))

    def test_only_an_image_by_digest_is_signed(self):
        done = self.sign("registry.test/shop/catalog:v1")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not an image by digest", done.stderr)
        self.assertFalse((self.tmp / "log").exists())

    @unittest.skipUnless(shutil.which("cosign"), "needs cosign")
    def test_the_signing_config_is_what_cosign_signing_config_create_writes(self):
        host, since = "brokkr.test", sigstore.SINCE
        out = self.tmp / "made.json"
        subprocess.run(["cosign", "signing-config", "create",
                        f"--fulcio=url=https://fulcio.{host},api-version=1,start-time={since},operator={host}",
                        f"--rekor=url=https://rekor.{host},api-version=1,start-time={since},operator={host}",
                        "--rekor-config=ANY",
                        f"--tsa=url=https://timestamp.{host}/api/v1/timestamp,api-version=1,start-time={since},"
                        f"operator={host}", "--tsa-config=EXACT:1", "--out", str(out)], check=True,
                       capture_output=True)
        self.assertEqual(json.loads(out.read_text()), sigstore.signing_config(ORIGIN))


# What builds an issuer, a certificate identity or a cosign verification:
# only sigstore.py may.
BUILDERS = re.compile(r"/oidc/\{|/oidc/\$|certificate-identity|certificate-oidc-issuer"
                      r"|verify-attestation|verify-blob-attestation|signing-config create")


def prose(name, text):
    """The line numbers of `name` that are prose: a Python file's
    docstrings, and every file's comments."""
    lines = set()
    if name.endswith(".py"):
        for node in ast.walk(ast.parse(text)):
            body = getattr(node, "body", None)
            if isinstance(body, list) and body and isinstance(body[0], ast.Expr) \
                    and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                lines.update(range(body[0].lineno, body[0].end_lineno + 1))
    return lines


def builders(name, text):
    """Each line of `name` that builds what only sigstore.py may: code, not
    prose (Markdown, docstrings and comments say how cosign is run, and
    may)."""
    if name.endswith(".md") or name.endswith(".patch") or "/docs/" in name:
        return []
    found, said = [], prose(name, text)
    for number, line in enumerate(text.splitlines(), 1):
        code = line.split(" # ", 1)[0].strip()
        if number in said or code.startswith("#") or not BUILDERS.search(code):
            continue
        found.append(f"{name}:{number}: {code}")
    return found


class OneVerifier(unittest.TestCase):
    def test_the_scan_finds_a_planted_builder_and_passes_prose(self):
        planted = 'issuer = f"{origin}/oidc/{org}"\nrun = "cosign verify-attestation --certificate-identity x"\n'
        self.assertEqual(len(builders("x.py", planted)), 2)
        self.assertEqual(len(builders("x.sh", '--certificate-oidc-issuer "$origin/oidc/$org"\n')), 1)
        self.assertEqual(builders("x.sh", "# cosign verify-attestation, as sigstore.py runs it\n"), [])
        self.assertEqual(builders("x.py", '"""Runs cosign verify-attestation."""\n' + planted[:0]), [])
        self.assertEqual(builders("README.md", planted), [])

    def test_only_sigstore_py_builds_an_issuer_an_identity_or_a_verification(self):
        listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", ],
                                capture_output=True, check=True).stdout.split(b"\0")
        found = []
        for name in filter(None, (entry.decode() for entry in listed)):
            path = ROOT / name
            if name == ".github/actions/sigstore/sigstore.py" or name.startswith("tests/") or not path.is_file():
                continue
            try:
                text = path.read_text()
            except UnicodeDecodeError:
                continue
            found += builders(name, text)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
