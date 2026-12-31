"""The one SLSA predicate builder (.github/actions/provenance/predicate.py), against a
fake runner token endpoint: the predicate @actions/attest builds, from the
job's ID token, refused without one or for another server's issuer."""
import base64
import importlib.util
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("predicate", ROOT / ".github/actions/provenance/predicate.py")
predicate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(predicate)

SERVER = "https://brokkr.test"
CLAIMS = {"iss": f"{SERVER}/oidc/private", "ref": "refs/heads/main", "sha": "a" * 40,
          "repository": "SHOP/payments", "event_name": "push",
          "job_workflow_ref": "SHOP/platform/.github/workflows/app-image.yml@refs/tags/v1",
          "workflow_ref": "SHOP/payments/.github/workflows/release.yml@refs/heads/main",
          "repository_id": "7", "repository_owner_id": "3", "runner_environment": "self-hosted",
          "run_id": "41", "run_attempt": "2"}


def jwt(claims):
    part = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"e30.{part}.c2ln"


class Endpoint(BaseHTTPRequestHandler):
    claims = CLAIMS
    asked = []

    def do_GET(self):
        Endpoint.asked.append((self.path, self.headers.get("authorization")))
        body = json.dumps({"value": jwt(Endpoint.claims)}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Predicate(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Endpoint)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        Endpoint.claims, Endpoint.asked = CLAIMS, []
        self.env = {"GITHUB_SERVER_URL": SERVER,
                    "ACTIONS_ID_TOKEN_REQUEST_URL": f"http://127.0.0.1:{self.server.server_port}/token?api-version=2.0",
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-token"}

    def written(self, *more):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "predicate.json"
            predicate.main([str(out), *more], self.env)
            return json.loads(out.read_text())

    def test_the_predicate_is_the_one_attest_build_provenance_builds(self):
        made = self.written()
        self.assertEqual(Endpoint.asked, [("/token?api-version=2.0&audience=nobody", "bearer runner-token")])
        self.assertEqual(made["buildDefinition"]["buildType"], "https://actions.github.io/buildtypes/workflow/v1")
        self.assertEqual(made["buildDefinition"]["externalParameters"]["workflow"],
                         {"ref": "refs/heads/main", "repository": f"{SERVER}/SHOP/payments",
                          "path": ".github/workflows/release.yml"})
        self.assertEqual(made["buildDefinition"]["internalParameters"]["github"],
                         {"event_name": "push", "repository_id": "7", "repository_owner_id": "3",
                          "runner_environment": "self-hosted"})
        self.assertEqual(made["buildDefinition"]["resolvedDependencies"],
                         [{"uri": f"git+{SERVER}/SHOP/payments@refs/heads/main", "digest": {"gitCommit": "a" * 40}}])
        # The builder is the reusable workflow that built, as the signing
        # certificate's subject names it.
        self.assertEqual(made["runDetails"]["builder"]["id"],
                         f"{SERVER}/SHOP/platform/.github/workflows/app-image.yml@refs/tags/v1")
        self.assertEqual(made["runDetails"]["metadata"]["invocationId"],
                         f"{SERVER}/SHOP/payments/actions/runs/41/attempts/2")

    def test_what_else_it_was_made_from_follows_the_commit(self):
        commit = self.written()["buildDefinition"]["resolvedDependencies"]
        self.assertEqual(self.written("")["buildDefinition"]["resolvedDependencies"], commit)
        one, two = "https://releases.test/shop/app-1.war", "https://releases.test/shop/lib-2.jar"
        made = self.written(f"{one} sha256:{'b' * 64}\n\n{two} sha256:{'c' * 64}\n")
        self.assertEqual(made["buildDefinition"]["resolvedDependencies"],
                         [*commit, {"uri": one, "digest": {"sha256": "b" * 64}},
                          {"uri": two, "digest": {"sha256": "c" * 64}}])

    def test_a_dependency_without_its_whole_digest_is_refused(self):
        good = f"https://releases.test/a.war sha256:{'b' * 64}"
        for bad in ("https://releases.test/a.war", f"a.war sha256:{'b' * 64}", good[:-1], good.upper(),
                    good + " more", good.replace("sha256", "sha1"), f"{good}\nnonsense", f"{good}\n{good}"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                self.written(bad)

    def test_a_job_without_an_id_token_is_told_to_ask_for_one(self):
        del self.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
        with self.assertRaisesRegex(SystemExit, "id-token: write"):
            self.written()

    def test_another_servers_issuer_or_a_missing_claim_is_refused(self):
        Endpoint.claims = {**CLAIMS, "iss": "https://elsewhere.test/oidc/private"}
        with self.assertRaisesRegex(SystemExit, "not https://brokkr.test's"):
            self.written()
        Endpoint.claims = {k: v for k, v in CLAIMS.items() if k != "job_workflow_ref"}
        with self.assertRaisesRegex(SystemExit, "lacks job_workflow_ref"):
            self.written()


if __name__ == "__main__":
    unittest.main()
