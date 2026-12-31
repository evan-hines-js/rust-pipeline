"""Failure explanations, checked offline: the workflow and its one action, and
the action's log tail, redaction and pull request comment against recorded
answers (fixtures), with no network."""
import importlib.util
import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
import rust_pipeline  # noqa: E402
FIXTURES = SOURCE / "tests/fixtures/explain"
NAME = ".github/actions/explain"
ACTION = SOURCE / NAME
WORKFLOW = SOURCE / ".github/workflows/explain-failure.yml"
AGENT = SOURCE / ".github/actions/agent"
spec = importlib.util.spec_from_file_location("explain_action", ACTION / "explain.py")
explain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(explain)

JOBS = re.compile(r"^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)", re.M | re.S)


class Published(unittest.TestCase):
    def test_the_workflow_runs_one_job_that_reads_and_may_fail_alone(self):
        workflow = WORKFLOW.read_text()
        self.assertIn("\npermissions:\n  actions: read\n  contents: read\njobs:\n", workflow)
        found = dict(JOBS.findall(workflow.split("\njobs:\n", 1)[1]))
        self.assertEqual(list(found), ["explain"])
        body = found["explain"]
        for line in ("runs-on: ${{ vars.AGENT_POOL }}", "continue-on-error: true", "timeout-minutes: 10"):
            self.assertIn(line, body)
        uses = re.findall(r"uses: (\S+)", body)
        self.assertEqual(set(uses), {rust_pipeline.action("explain")}, "the action as it stands")
        self.assertTrue((ACTION / "action.yml").is_file())
        # Each step holds its own credential and no other.
        steps = body.split("\n      - name: ")[1:]
        self.assertEqual(len(steps), 3)
        self.assertNotIn("secrets.", steps[0] + steps[2])
        for line in ("AI_BASE_URL: ${{ vars.AI_BASE_URL }}", "AI_MODEL: ${{ vars.AI_MODEL }}",
                     "AI_API_KEY: ${{ secrets.AI_API_KEY }}"):
            self.assertIn(line, steps[1])
        self.assertIn("AI_MODEL: ${{ vars.AI_MODEL }}", steps[2], "the comment names the model")
        outputs = ("failure_kind", "failure_headline", "failure_report", "ai_model")
        for name in outputs:
            self.assertIn(f"      {name}: ${{{{ steps.post.outputs.{name} }}}}\n", body)
            self.assertIn(f"        value: ${{{{ jobs.explain.outputs.{name} }}}}\n", workflow)
        self.assertIn("        id: post\n", steps[2])
        action = (ACTION / "action.yml").read_text()
        for name in outputs:
            self.assertIn(f"    value: ${{{{ steps.do.outputs.{name} }}}}\n", action)
        # The action reads the run with the job's token, as a header; it
        # posts with the checkout's token, from the job's git configuration.
        self.assertNotIn("github.token", steps[0] + steps[1] + steps[2])
        self.assertIn("GITHUB_TOKEN: ${{ github.token }}", action)

    def test_the_model_is_called_the_one_way_the_review_calls_it(self):
        for name in ("opencode.sh", "provider.json"):
            self.assertTrue((AGENT / name).is_file(), "beside the action")
            self.assertFalse((ACTION / name).exists(), "one copy only")
        ask = (ACTION / "ask.sh").read_text()
        self.assertIn('sh "$here/../agent/opencode.sh" "$here/agent.json"', ask)
        self.assertEqual(json.loads((ACTION / "agent.json").read_text())["agent"]["explainer"]["permission"],
                         {"*": "deny"})


class Reading(unittest.TestCase):
    def test_the_tail_ends_just_past_the_last_error(self):
        lines = explain.tail((FIXTURES / "scan.log").read_text())
        self.assertEqual(len(lines), explain.TAIL)
        error = lines.index("##[error]Process completed with exit code 1.")
        self.assertEqual(len(lines) - error - 1, explain.AFTER)
        self.assertFalse(any(re.match(r"\d{4}-\d\d-\d\dT", line) for line in lines), "no timestamps")
        self.assertIn("| spring-beans | CVE-2022-22965 | CRITICAL | 5.3.17 | 5.3.18 |", lines)
        self.assertEqual(explain.tail("one\ntwo\nthree\n", most=2), ["two", "three"])

    def test_secrets_are_masked_before_anything_leaves(self):
        cases = {
            "Authorization: Bearer abc.def.ghi": "Authorization: [redacted]",
            "curl -H 'authorization: token 0123456789abcdef'": "curl -H 'authorization: [redacted]",
            "git clone https://ci:hunter2@bitbucket.test/x.git": "git clone https://[redacted]@bitbucket.test/x.git",
            "export GITHUB_TOKEN=ghs_0123456789abcdefghijABCDEFGHIJ": "export GITHUB_TOKEN=[redacted]",
            '{"client_secret": "s3cr3t-value"}': '{"client_secret": "[redacted]"}',
            "key sk-0123456789abcdefghijklmnop used": "key [redacted] used",
            "token BBDC-NzQ1OTk4MTIzNDU2Ojx1k2pQ0aQ+eXYz": "token [redacted]",
            "id AKIAABCDEFGHIJKLMNOP": "id [redacted]",
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2IifQ.c2ln": "jwt [redacted]",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----": "[redacted]",
            "Tests run: 12, Failures: 1, Errors: 0": "Tests run: 12, Failures: 1, Errors: 0",
            "password: correct horse": "password: [redacted] horse",
        }
        for text, masked in cases.items():
            self.assertEqual(explain.redact(text), masked, text)

    def test_the_prompt_holds_the_failed_jobs_tails_redacted(self):
        listed = json.loads((FIXTURES / "jobs.json").read_text())

        class Api:
            def jobs(self, run):
                assert run == "4242"
                return listed["jobs"]

            def log(self, job):
                assert job == 911, "only the failed job's log is read"
                return (FIXTURES / "scan.log").read_text()

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "explain"
            self.assertTrue(explain.read(directory, {"GITHUB_RUN_ID": "4242"}, Api()))
            state = json.loads((directory / "state.json").read_text())
            prompt = (directory / "failures.md").read_text()
        self.assertEqual(state["run_url"], "https://brokkr.example.test/#/public/run/r-1")
        self.assertEqual([(j["name"], j["steps"]) for j in state["jobs"]],
                         [("scan", ["Fail on high or critical findings"])])
        self.assertIn("## Job `scan`: failure\nFailed steps: Fail on high or critical findings", prompt)
        self.assertIn("CVE-2022-22965", prompt)
        for secret in ("hunter2", "eyJhbGci", "BBDC-", "eyJraWQi"):
            self.assertNotIn(secret, prompt)
        self.assertNotIn("lint", prompt)

    def test_a_passing_run_reads_no_log(self):
        class Api:
            def jobs(self, run):
                return [{"id": 1, "name": "scan", "status": "completed", "conclusion": "success", "steps": []}]

            def log(self, job):
                raise AssertionError("no log is read")

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self.assertFalse(explain.read(directory, {"GITHUB_RUN_ID": "1"}, Api()))
            self.assertFalse((directory / "failures.md").exists())


class Recorded:
    """Bitbucket's pull request API as recorded: each call answered from
    `answers`, {(method, path prefix): (status, body)}, the calls kept."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        for (verb, prefix), answer in self.answers.items():
            if verb == method and path.startswith(prefix):
                return answer
        raise AssertionError(f"unexpected {method} {path}")


def pages():
    return {("GET", "/activities?limit=100&start=0"): (200, json.loads((FIXTURES / "activities.json").read_text())),
            ("GET", "/activities?limit=100&start=2"): (200, json.loads((FIXTURES / "activities-2.json").read_text()))}


class Commenting(unittest.TestCase):
    def test_a_failure_again_updates_the_explanation_in_place(self):
        bitbucket = Recorded({**pages(), ("PUT", "/comments/71"): (200, {"id": 71})})
        self.assertEqual(explain.upsert(bitbucket, "new"), "updated comment 71")
        self.assertEqual(bitbucket.calls[-1], ("PUT", "/comments/71", {"version": 3, "text": "new"}))

    def test_a_first_failure_posts_one_marked_comment_linking_the_run(self):
        first = {("GET", "/activities"): (200, {"isLastPage": True, "values": []}),
                 ("POST", "/comments"): (201, {"id": 80})}
        bitbucket = Recorded(first)
        text = explain.body("**What failed**: scan", "https://brokkr.example.test/#/public/run/r-1", "deepseek-flash")
        self.assertEqual(explain.upsert(bitbucket, text), "posted comment 80")
        posted = bitbucket.calls[-1][2]["text"]
        self.assertTrue(posted.startswith(explain.MARKER + "\n### AI explanation (model: deepseek-flash)\n"))
        self.assertIn("automated explanation of [the failed run](https://brokkr.example.test/#/public/run/r-1)", posted)

    def test_an_explanation_it_may_not_edit_is_followed_by_a_new_one(self):
        bitbucket = Recorded({**pages(), ("PUT", "/comments/71"): (403, None), ("POST", "/comments"): (201, {"id": 81})})
        self.assertEqual(explain.upsert(bitbucket, "new"), "posted comment 81")

    def test_a_pass_deletes_the_explanation_or_resolves_one_with_replies(self):
        bitbucket = Recorded({**pages(), ("DELETE", "/comments/71?version=3"): (204, None)})
        self.assertEqual(explain.resolve(bitbucket), "deleted comment 71")
        replied = Recorded({**pages(), ("DELETE", "/comments/71"): (409, None), ("PUT", "/comments/71"): (200, {})})
        self.assertEqual(explain.resolve(replied), "resolved comment 71")
        method, _, sent = replied.calls[-1]
        self.assertEqual((method, sent["state"], sent["version"]), ("PUT", "RESOLVED", 3))
        self.assertIn("### Resolved: a later run passed", sent["text"])
        nothing = Recorded({("GET", "/activities"): (200, {"isLastPage": True, "values": []})})
        self.assertEqual(explain.resolve(nothing), "no earlier explanation")

    def test_no_answer_from_the_model_posts_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "state.json").write_text(json.dumps({"failed": True, "run_url": None, "jobs": []}))
            bitbucket = Recorded({})
            self.assertIn("no explanation to post", explain.post(directory, {}, bitbucket))
            self.assertEqual(bitbucket.calls, [])
            (directory / "explanation.md").write_text("The scan failed: ghs_0123456789abcdefghijABCDEFGHIJ leaked.\n")
            bitbucket = Recorded({("GET", "/activities"): (200, {"isLastPage": True, "values": []}),
                                  ("POST", "/comments"): (201, {"id": 82})})
            explain.post(directory, {"AI_MODEL": "m-1"}, bitbucket)
            self.assertIn("The scan failed: [redacted] leaked.", bitbucket.calls[-1][2]["text"])
            self.assertIn("### AI explanation (model: m-1)", bitbucket.calls[-1][2]["text"])

    def test_with_no_ai_provider_it_says_so_and_asks_nothing(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "failures.md").write_text("## Job `scan`: failure\n")
            for env in ({}, {"AI_BASE_URL": "https://ai.example.test"}, {"AI_API_KEY": "k"}):
                done = subprocess.run(["sh", str(ACTION / "ask.sh"), tmp], capture_output=True, text=True,
                                      env={"PATH": "/usr/bin:/bin", **env})
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn("no AI provider configured", done.stdout)
                self.assertFalse((Path(tmp) / "explanation.md").exists())

    def test_the_answer_gives_the_jobs_outputs_and_step_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "state.json").write_text(json.dumps({"failed": True, "run_url": "https://b.test/#/o/run/r", "jobs": []}))
            (directory / "model").write_text("deepseek-flash\n")
            (directory / "explanation.md").write_text(
                "**Kind:** app\nHeadline: The scan found CVE-2022-22965 in spring-beans (token ghs_0123456789abcdefghijABCDEFGHIJ)"
                + " and more" * 40 + "\n\n**What failed**: scan.\n")
            output, summary = directory / "output", directory / "summary"
            explain.record(directory, {"GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)})
            found = dict(line.split("=", 1) for line in output.read_text().splitlines())
            self.assertEqual(found["failure_kind"], "app")
            self.assertTrue(found["failure_headline"].startswith("The scan found CVE-2022-22965 in spring-beans (token [redacted])"))
            self.assertLessEqual(len(found["failure_headline"]), explain.MOST_HEADLINE)
            self.assertEqual((found["failure_report"], found["ai_model"]), ("", "deepseek-flash"))
            written = summary.read_text()
            self.assertTrue(written.startswith("### AI explanation (model: deepseek-flash)"), written)
            self.assertIn("**What failed**: scan.", written)
            self.assertNotIn("Headline:", written)
            # Any other kind is unknown; no provider names no model; no
            # summary file is no summary.
            (directory / "explanation.md").write_text("Kind: flaky\nHeadline: x\n\nbody\n")
            (directory / "model").write_text("\n")
            output.unlink()
            explain.record(directory, {"GITHUB_OUTPUT": str(output)})
            found = dict(line.split("=", 1) for line in output.read_text().splitlines())
            self.assertEqual((found["failure_kind"], found["ai_model"]), ("unknown", ""))
            (directory / "explanation.md").unlink()
            output.unlink()
            explain.record(directory, {"GITHUB_OUTPUT": str(output)})
            found = dict(line.split("=", 1) for line in output.read_text().splitlines())
            self.assertEqual(found, {"failure_kind": "unknown", "failure_headline": "", "failure_report": "",
                                     "ai_model": ""})

    def test_the_explainer_never_fails_its_step(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(explain.main(["explain.py", "read", tmp], {}), 0)
            self.assertEqual(explain.main(["explain.py", "post", tmp], {}), 0)
        self.assertEqual(out.getvalue().count("::warning::failure explanation:"), 2)


if __name__ == "__main__":
    unittest.main()
