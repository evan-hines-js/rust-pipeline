"""The one bundle attacher (.github/actions/provenance/attach.sh), against a stand-in
oras that writes down how it was called."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/actions/provenance/attach.sh"
IMAGE = "registry.test:5000/shop/base@sha256:" + "a" * 64
TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"


class Attach(unittest.TestCase):
    def attach(self, image, content="{}", ca=False):
        with tempfile.TemporaryDirectory() as made:
            made = Path(made).resolve()
            oras = made / "oras"
            oras.write_text('#!/bin/sh\npwd > "$CALLS"\nprintf "%s\\n" "$@" >> "$CALLS"\n')
            oras.chmod(0o755)
            (made / "out").mkdir()
            (made / "out/attestation.json").write_text(content)
            if ca:
                (made / "certs/registry.test:5000").mkdir(parents=True)
                (made / "certs/registry.test:5000/ca.crt").write_text("CA")
            done = subprocess.run(["bash", str(SCRIPT), image, str(made / "out/attestation.json")], text=True,
                                  capture_output=True, env={"PATH": f"{made}:{os.environ['PATH']}",
                                                            "CALLS": str(made / "calls"),
                                                            "REGISTRY_CERTS": str(made / "certs")})
            calls = made / "calls"
            said = calls.read_text().replace(str(made), "MADE").splitlines() if calls.exists() else None
            return done, said

    def test_the_bundle_is_attached_as_actions_attest_pushes_one(self):
        for ca in (False, True):
            done, said = self.attach(IMAGE, ca=ca)
            self.assertEqual(done.returncode, 0, done.stderr)
            trusted = ["--ca-file", "MADE/certs/registry.test:5000/ca.crt"] if ca else []
            self.assertEqual(said, ["MADE/out", "attach", *trusted, "--artifact-type", TYPE,
                                    "--annotation", "dev.sigstore.bundle.content=dsse-envelope",
                                    "--annotation", "dev.sigstore.bundle.predicateType=https://slsa.dev/provenance/v1",
                                    IMAGE, f"attestation.json:{TYPE}"])

    def test_an_image_by_tag_or_an_empty_bundle_is_refused(self):
        for image, content, why in (("registry.test:5000/shop/base:v1", "{}", "not an image by digest"),
                                    (IMAGE, "", "no bundle at")):
            done, said = self.attach(image, content)
            self.assertEqual((done.returncode, said), (1, None))
            self.assertIn(why, done.stderr)


if __name__ == "__main__":
    unittest.main()
