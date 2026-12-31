"""What a deploy writes to the deployment repository: the image's line and,
where the caller names one, its chart, in one commit (.github/actions/deploy/deploy.sh)."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent.parent / ".github/actions/deploy/deploy.sh"
IMAGE = "registry.example.com/team/product@sha256:" + "a" * 64
FILE = "production/app.yaml"
CHART = "deploy/chart"


class Deploy(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
        self.product = self.repository("product", {
            f"{CHART}/Chart.yaml": "version: 2\n", f"{CHART}/templates/app.yaml": "new\n", "src/main.rs": "\n"})
        self.seed = self.repository("seed", {
            FILE: "app:\n  image: old\n", f"{CHART}/Chart.yaml": "version: 1\n",
            f"{CHART}/templates/gone.yaml": "old\n", "other/kept.yaml": "kept\n"})
        self.remote = self.root / "deployment.git"
        self.git(self.root, "clone", "--quiet", "--bare", str(self.seed), str(self.remote))

    def git(self, at, *args):
        return subprocess.run(["git", *args], cwd=at, env=self.env, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True).stdout

    def write(self, at, files):
        for name, text in files.items():
            (at / name).parent.mkdir(parents=True, exist_ok=True)
            (at / name).write_text(text)
        self.git(at, "add", "--all", "--force")
        self.git(at, "commit", "--quiet", "--message", "c")

    def repository(self, name, files):
        at = self.root / name
        at.mkdir()
        self.git(at, "init", "--quiet", "--initial-branch", "main")
        self.write(at, files)
        return at

    def deploy(self, chart=CHART, file=FILE):
        env = dict(self.env, IMAGE=IMAGE, ENVIRONMENT="production", DEPLOYMENT_FILE=file, DEPLOYMENT_TOKEN="secret",
                   DEPLOYMENT_REPOSITORY=f"file://{self.remote}", CHART=chart, RUNNER_TEMP=str(self.root),
                   GITHUB_WORKSPACE=str(self.product),
                   GITHUB_SHA=self.git(self.product, "rev-parse", "HEAD").strip())
        return subprocess.run(["bash", str(SCRIPT)], env=env, cwd=self.root, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, universal_newlines=True)

    def deployed(self):
        """Every file the deployment repository holds, with its text."""
        names = self.git(self.remote, "ls-tree", "-r", "-z", "--name-only", "main").split("\0")[:-1]
        return {name: self.git(self.remote, "show", f"main:{name}") for name in names}

    def commits(self):
        return int(self.git(self.remote, "rev-list", "--count", "main"))

    def refused(self, why, **asked):
        before = self.deployed()
        done = self.deploy(**asked)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn(why, done.stdout)
        self.assertEqual(self.deployed(), before)

    def test_without_a_chart_the_image_line_alone_changes(self):
        before = self.deployed()
        done = self.deploy(chart="")
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.deployed(), dict(before, **{FILE: f"app:\n  image: {IMAGE}\n"}))

    def test_the_chart_is_replaced_whole_in_the_images_commit(self):
        done = self.deploy()
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.deployed(), {
            FILE: f"app:\n  image: {IMAGE}\n", f"{CHART}/Chart.yaml": "version: 2\n",
            f"{CHART}/templates/app.yaml": "new\n", "other/kept.yaml": "kept\n"})
        self.assertEqual(self.commits(), 2)

    def test_what_is_already_deployed_makes_no_commit(self):
        self.assertEqual(self.deploy().returncode, 0)
        done = self.deploy()
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("already deploys", done.stdout)
        self.assertEqual(self.commits(), 2)

    def test_a_file_only_added_to_the_chart_is_deployed(self):
        self.assertEqual(self.deploy().returncode, 0)
        self.write(self.product, {f"{CHART}/templates/more.yaml": "more\n"})
        self.assertEqual(self.deploy().returncode, 0)
        self.assertEqual(self.deployed()[f"{CHART}/templates/more.yaml"], "more\n")

    def test_a_chart_file_the_deployment_repository_ignores_is_deployed(self):
        self.write(self.seed, {".gitignore": "*.tgz\n"})
        self.git(self.seed, "push", "--quiet", str(self.remote), "main")
        self.write(self.product, {f"{CHART}/charts/db.tgz": "packed\n"})
        self.assertEqual(self.deploy().returncode, 0)
        self.assertEqual(self.deployed()[f"{CHART}/charts/db.tgz"], "packed\n")

    def test_a_deploy_that_lost_the_race_is_made_again_on_top(self):
        """Another deploy lands between this one's clone and its push: the
        remote's hook makes it once, refusing the push it met."""
        self.write(self.seed, {"other/theirs.yaml": "theirs\n", f"{CHART}/templates/theirs.yaml": "theirs\n"})
        self.git(self.seed, "push", "--quiet", str(self.remote), "main:refs/heads/theirs")
        hook = self.remote / "hooks/pre-receive"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nunset GIT_QUARANTINE_PATH\n[ -e raced ] && exit 0\n: > raced\n"
                        "git update-ref refs/heads/main refs/heads/theirs\nexit 1\n")
        hook.chmod(0o755)
        done = self.deploy()
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("deployed first (attempt 1)", done.stdout)
        held = self.deployed()
        self.assertEqual(held["other/theirs.yaml"], "theirs\n")
        self.assertNotIn(f"{CHART}/templates/theirs.yaml", held)
        self.assertEqual(held[f"{CHART}/templates/app.yaml"], "new\n")

    def test_a_path_that_is_no_directory_inside_the_repository_is_refused(self):
        for chart in ("/etc", "..", "deploy/../..", ".", "./deploy", "deploy/", "deploy//chart", ".git", "deploy/.git/x"):
            with self.subTest(chart=chart):
                self.refused("must be a plain path", chart=chart)

    def test_a_chart_the_built_commit_does_not_hold_is_refused(self):
        self.refused("is not a directory of the commit built", chart="deploy/other")
        self.refused("is not a directory of the commit built", chart="src/main.rs")

    def test_a_chart_holding_a_link_is_refused(self):
        os.symlink("/etc/passwd", self.product / CHART / "linked")
        self.write(self.product, {})
        self.refused("holds something other than plain files")

    def test_a_link_in_the_deployment_repository_is_not_followed(self):
        self.git(self.seed, "rm", "-r", "--quiet", "deploy")
        os.symlink("other", self.seed / "deploy")
        self.write(self.seed, {})
        self.git(self.seed, "push", "--quiet", str(self.remote), "main")
        self.refused("is a link in the deployment repository")

    def test_a_chart_holding_the_deployment_file_is_refused(self):
        for file in ("production/app.yaml", "other/../production/app.yaml"):
            with self.subTest(file=file):
                self.write(self.product, {"production/Chart.yaml": file})
                self.refused("would replace", chart="production", file=file)


if __name__ == "__main__":
    unittest.main()
