"""The review's comments, posted against a recorded Bitbucket: the summary,
each comment on a line the diff shows, and the rest listed; and no review
where no AI provider is configured."""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REVIEW = Path(__file__).resolve().parents[1] / ".github/actions/review"
spec = importlib.util.spec_from_file_location("post_under_test", REVIEW / "post.py")
post = importlib.util.module_from_spec(spec)
spec.loader.exec_module(post)

DIFF = """--- a/src/app.py
+++ b/src/app.py
@@ -10,2 +10,3 @@
 kept
+added
 also kept
"""


class Post(unittest.TestCase):
    def posted(self, review):
        """The comments posted for the agent's answer `review`."""
        sent = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "event.json").write_text(json.dumps({"repository": {"full_name": "TEAM/app"},
                                                         "pull_request": {"number": 7}}))
            (root / "diff").write_text(DIFF)
            if review is not None:
                (root / "review").write_text(review)
            env = {"GITHUB_EVENT_PATH": str(root / "event.json"), "REPOSITORY_HOST_URL": "https://bitbucket.test/scm",
                   "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://bitbucket.test/scm/team/app.git.extraheader",
                   "GIT_CONFIG_VALUE_0": "Authorization: Bearer checkout", "AI_MODEL": "m-1"}

            def record(api, token, body):
                self.assertEqual((api, token), ("https://bitbucket.test/rest/api/latest/projects/TEAM/repos/app"
                                                "/pull-requests/7/comments", "checkout"))
                sent.append(body)
                return {"id": len(sent)}
            with patch.dict(os.environ, env), patch.object(post, "post", record), \
                    patch.object(sys, "argv", ["post.py", str(root / "review"), str(root / "diff")]), \
                    patch("builtins.print"):
                post.main()
        return sent

    def test_a_comment_goes_on_its_line_and_one_off_the_diff_in_the_summary(self):
        comment = {"path": "src/app.py", "severity": "bug"}
        summary, added, kept = self.posted("Here it is: " + json.dumps({"summary": "Two things.", "comments": [
            {**comment, "line": 11, "body": "On an added line"}, {**comment, "line": 12, "body": "On a kept line"},
            {**comment, "line": 90, "body": "Nowhere"}, {"path": "src/app.py"}]}))
        self.assertIn("Two things.", summary["text"])
        self.assertIn("- `src/app.py:90` **bug**: Nowhere", summary["text"])
        self.assertIn("2 inline comments below.", summary["text"])
        self.assertEqual([(c["anchor"]["line"], c["anchor"]["lineType"], c["text"]) for c in (added, kept)],
                         [(11, "ADDED", "**bug**: On an added line"), (12, "CONTEXT", "**bug**: On a kept line")])

    def test_an_answer_that_is_no_review_is_posted_as_it_is_and_none_posts_nothing(self):
        only, = self.posted("I could not read it.")
        self.assertIn("I could not read it.", only["text"])
        self.assertEqual(self.posted(None), [])

    def test_the_reviewer_is_told_what_is_proven_already(self):
        with tempfile.TemporaryDirectory() as tmp:
            review, agent, diff, out = Path(tmp, "review"), Path(tmp, "agent"), Path(tmp, "diff"), Path(tmp, "out")
            review.mkdir()
            agent.mkdir()
            shutil.copy(REVIEW / "review.sh", review)
            (agent / "opencode.sh").write_text('echo "$3"\n')
            diff.write_text(DIFF)
            for known, asked in ((["The tests passed."], "against the base branch. The tests passed.\n"),
                                 ([], "against the base branch.\n")):
                subprocess.run(["sh", str(review / "review.sh"), str(diff), str(out), *known], capture_output=True, check=True,
                               env={"PATH": "/usr/bin:/bin", "AI_BASE_URL": "https://ai.test", "AI_API_KEY": "k"})
                self.assertTrue(out.read_text().endswith(asked), out.read_text())

    def test_with_no_ai_provider_there_is_no_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            diff, out = Path(tmp, "diff"), Path(tmp, "out")
            diff.write_text(DIFF)
            done = subprocess.run(["sh", str(REVIEW / "review.sh"), str(diff), str(out)], capture_output=True,
                                  text=True, env={"PATH": "/usr/bin:/bin"})
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("no AI provider configured", done.stdout)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
