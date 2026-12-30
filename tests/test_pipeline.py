"""The Rust pipeline as it is published, checked offline: each commit is named
by its content alone, as Git names it, every action is pinned, and provenance
is signed in the job that pushes and verified on the signer's identity."""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
import rust_pipeline  # noqa: E402

USES = re.compile(r"^[^#\n]*uses:\s*(\S+)", re.M)
SIGNS = ("    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n")


def jobs_of(workflow):
    """{job: its text} of a workflow's jobs."""
    return dict(re.findall(r"^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)", workflow.split("\njobs:\n")[1], re.M | re.S))


class Pipeline(unittest.TestCase):
    def test_the_published_workflow_pins_every_action_by_commit(self):
        (_, actions_files, first), (_, files, _) = rust_pipeline.pipeline()
        workflow = "\n".join(files[path].decode() for path in rust_pipeline.WORKFLOWS)
        self.assertNotIn(rust_pipeline.UNPUBLISHED, workflow)
        for used in USES.findall(workflow):
            name, _, ref = used.partition("@")
            if name.startswith("PIPELINES/rust/"):
                self.assertEqual(ref, first)
                self.assertIn(name.split("/", 2)[2] + "/action.yml", actions_files)
            elif name not in ("actions/upload-artifact", "actions/download-artifact"):
                self.assertRegex(ref, r"^[0-9a-f]{40}$", used)
        # The one predicate builder, attacher, signer, verifier and deploy
        # script, byte for byte.
        for path, source in ((".github/actions/provenance/predicate.py", "scripts/predicate.py"),
                             (".github/actions/provenance/attach.sh", "scripts/attach.sh"),
                             (".github/actions/sign/sigstore.py", "scripts/sigstore.py"),
                             (".github/actions/verify/sigstore.py", "scripts/sigstore.py"),
                             (".github/actions/deploy/deploy.sh", "scripts/deploy.sh")):
            self.assertEqual(files[path], (SOURCE / source).read_bytes())
        # None kept in the pipeline's source.
        for path in (SOURCE / ".github/actions").rglob("*"):
            self.assertNotIn(path.name, ("predicate.py", "attach.sh", "sigstore.py", "deploy.sh"), path)

    def test_every_job_has_a_timeout_and_reads_no_more_than_the_repository(self):
        workflow = (SOURCE / rust_pipeline.WORKFLOW).read_text()
        self.assertIn("\npermissions:\n  contents: read\n", workflow)
        jobs = jobs_of(workflow)
        self.assertEqual(list(jobs), ["workflows", "deny", "check", "console", "scan", "image", "deploy"])
        for name, body in jobs.items():
            self.assertIn("timeout-minutes:", body, name)
            if name == "image":
                self.assertEqual(body.count("permissions:"), 1)
                self.assertIn(SIGNS, body, "the image job may sign, and nothing more")
            else:
                self.assertNotIn("permissions:", body, f"{name} widens nothing")
            self.assertNotIn("persist-credentials: true", body)
            self.assertEqual(body.count("actions/checkout@"), body.count("persist-credentials: false"), name)
            if name != "deploy":
                self.assertNotIn("secrets.", body, f"only the deploy job reads a secret, not {name}")

    def test_each_check_stage_is_its_own_job_and_the_deploy_needs_them_all(self):
        """The caller lists its Dockerfile's check stages; each runs in its
        own runner beside the others, one failing stops none of them, and
        the deploy job waits for every one: a matrix job's result is success
        only when all of its jobs succeeded."""
        jobs = jobs_of((SOURCE / rust_pipeline.WORKFLOW).read_text())
        self.assertIn("    strategy:\n      fail-fast: false\n      matrix:\n"
                      "        target: ${{ fromJSON(inputs.check-targets) }}\n", jobs["check"])
        self.assertIn("    name: ${{ matrix.target }}\n", jobs["check"])
        self.assertIn("          TARGET: ${{ matrix.target }}\n", jobs["check"])
        self.assertRegex(jobs["deploy"], r"needs: \[[^\]]*\bcheck\b")
        self.assertIn("needs.check.result == 'success'", jobs["deploy"])

    def test_what_a_check_stage_reports_is_kept_when_it_fails_too(self):
        """Each stage has /report, a folder of its own any user of its may
        write; what it holds is the run's artifact, named by the stage."""
        check = jobs_of((SOURCE / rust_pipeline.WORKFLOW).read_text())["check"]
        self.assertIn('          mkdir -m 0777 "$REPORT"\n', check)
        self.assertIn('buildah build --volume "$REPORT:/report" --target "$TARGET"', check)
        keep = check.split("      - name: Keep the stage's report\n")[1]
        self.assertIn("        if: always()\n", keep)
        self.assertIn("          name: report-${{ matrix.target }}\n", keep)
        self.assertIn("          path: ${{ runner.temp }}/report\n", keep)
        self.assertIn("          if-no-files-found: ignore\n", keep)

    def test_the_image_is_signed_right_after_its_push_and_nothing_names_subjects(self):
        """Provenance is signed in the job that pushed, by the pipeline's
        provenance action given the pushed digest: no job output names a
        subject for the server to sign, and no build label asks it to."""
        workflow = (SOURCE / rust_pipeline.WORKFLOW).read_text()
        image = jobs_of(workflow)["image"]
        steps = image.split("\n      - ")
        push = next(i for i, step in enumerate(steps) if "id: push" in step)
        self.assertIn('echo "digest=$digest" >> "$GITHUB_OUTPUT"', steps[push])
        signing = steps[push + 1] + "\n"
        self.assertTrue(signing.startswith("uses: PIPELINES/rust/.github/actions/provenance@"), signing)
        self.assertIn("subject-name: ${{ vars.REGISTRY }}/${{ inputs.image }}\n", signing)
        self.assertIn("subject-digest: ${{ steps.push.outputs.digest }}\n", signing)
        # Then the image itself, with stock cosign through the Brokkr's
        # Fulcio, Rekor and timestamp authority.
        cosign = steps[push + 2]
        self.assertTrue(cosign.startswith("uses: PIPELINES/rust/.github/actions/sign@"), cosign)
        self.assertIn("image: ${{ steps.push.outputs.image }}\n", cosign)
        self.assertIn("origin: ${{ vars.BROKKR_ORIGIN }}", cosign)
        # Last, once pushed and signed, the artifact `image` names it by
        # digest, for whoever deploys it.
        named, upload = steps[push + 3:]
        self.assertIn("if: github.event_name != 'pull_request'\n", named)
        self.assertIn("IMAGE: ${{ steps.push.outputs.image }}\n", named)
        self.assertIn('run: |\n          printf \'{"image": "%s"}\\n\' "$IMAGE" > "$RUNNER_TEMP/image.json"', named)
        self.assertTrue(upload.startswith("uses: actions/upload-artifact@v7\n"), upload)
        self.assertIn("if: github.event_name != 'pull_request'\n", upload)
        self.assertIn("          name: image\n          path: ${{ runner.temp }}/image.json\n", upload + "\n")
        sign = (SOURCE / ".github/actions/sign/action.yml").read_text()
        self.assertIn("uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4", sign)
        # The one signer (scripts/sigstore.py, test_sigstore.py).
        self.assertIn('run: python3 -B "${{ github.action_path }}/sigstore.py" sign --origin "$ORIGIN" "$IMAGE"\n', sign)
        self.assertNotIn("cosign ", sign.partition("runs:")[2])
        self.assertNotRegex(workflow, r"\bsubjects[:=]", "no job names subjects for the server to sign")
        self.assertNotIn("dev.brokkr.run", workflow)
        action = (SOURCE / ".github/actions/provenance/action.yml").read_text()
        self.assertIn('python3 -B "$PREDICATE" "$RUNNER_TEMP/predicate.json"', action)
        self.assertIn("uses: actions/attest@508db95dd578ae2727ebd6217d5ba78e4fbda05d # v4.2.1", action)
        for line in ("predicate-type: https://slsa.dev/provenance/v1", "predicate-path: ${{ runner.temp }}/predicate.json",
                     "create-storage-record: false"):
            self.assertIn(f"        {line}\n", action)
        self.assertNotIn("push-to-registry", action)
        self.assertIn('run: bash "$ATTACH" "$IMAGE" "$BUNDLE"\n', action)

    def test_the_deploy_job_verifies_on_the_issuer_and_the_pipelines_own_workflow(self):
        """The deploy job's first step verifies the image with cosign: the
        Brokkr's trusted root, the organization's issuer, and the signer, this
        pipeline's workflow as published at a full ref or commit; then the
        predicate cosign verified must name this repository's run of the
        caller's workflow on this ref."""
        workflow = (SOURCE / rust_pipeline.WORKFLOW).read_text()
        verify = jobs_of(workflow)["deploy"].split("\n    steps:\n      - ")[1].split("\n      - ")[0] + "\n"
        self.assertTrue(verify.startswith("uses: PIPELINES/rust/.github/actions/verify@"), verify)
        self.assertIn(f"signer: {rust_pipeline.KEY}/{rust_pipeline.SLUG}/{rust_pipeline.WORKFLOW}\n", verify)
        for line in ("image: ${{ needs.image.outputs.image }}", "workflow: ${{ inputs.workflow }}",
                     "origin: ${{ vars.BROKKR_ORIGIN }}", "organization: ${{ vars.BROKKR_ORG }}"):
            self.assertIn(f"          {line}\n", verify)
        action = (SOURCE / ".github/actions/verify/action.yml").read_text()
        self.assertIn("uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4", action)
        # The one verifier (scripts/sigstore.py, test_sigstore.py):
        # this repository's run, on this ref.
        self.assertIn('python3 -B "${{ github.action_path }}/sigstore.py" verify --origin "$ORIGIN" \\\n'
                      '          --organization "$ORGANIZATION" --signer "$SIGNER" --repository "$GITHUB_REPOSITORY" \\\n'
                      '          --workflow "$WORKFLOW" --ref "$GITHUB_REF" "$IMAGE"\n', action)
        self.assertNotIn("cosign ", action.partition("runs:")[2])

    def test_rustup_is_pinned_once_and_tools_sh_reads_that_pin(self):
        """rustup-init's release and digests live in the tools action's
        rustup.pin, published with it; tools.sh reads it, and no other file
        repeats it."""
        pin = SOURCE / ".github/actions/tools/rustup.pin"
        rows = [line for line in pin.read_text().splitlines() if line and not line.startswith("#")]
        values = dict(row.split("=", 1) for row in rows)
        self.assertEqual(len(values), len(rows), "assignments and comments only")
        self.assertEqual(set(values), {"RUSTUP_VERSION", "RUSTUP_SHA256_X86_64", "RUSTUP_SHA256_AARCH64"})
        self.assertRegex(values["RUSTUP_VERSION"], r"^\d+\.\d+\.\d+$")
        for key in ("RUSTUP_SHA256_X86_64", "RUSTUP_SHA256_AARCH64"):
            self.assertRegex(values[key], r"^[0-9a-f]{64}$")
        tools = (SOURCE / ".github/actions/tools/tools.sh").read_text()
        self.assertIn('. "$(dirname "${BASH_SOURCE[0]}")/rustup.pin"', tools)
        self.assertIn("rustup/archive/$RUSTUP_VERSION/", tools)
        found = subprocess.run(["git", "-C", str(SOURCE), "grep", "--untracked", "-l", "-e", values["RUSTUP_SHA256_X86_64"],
                                "-e", values["RUSTUP_SHA256_AARCH64"], "-e", "rustup/archive/" + values["RUSTUP_VERSION"]],
                               capture_output=True, text=True).stdout.split()
        self.assertEqual(found, [str(pin.relative_to(SOURCE))])

    def test_git_names_each_commit_as_the_content_does(self):
        name, email, date = rust_pipeline.AUTHOR
        env = {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_AUTHOR_DATE": date, "PATH": "/usr/bin:/bin",
               "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email, "GIT_COMMITTER_DATE": date,
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "HOME": "/nonexistent"}
        for message, files, commit in rust_pipeline.pipeline():
            with tempfile.TemporaryDirectory() as tmp:
                git = ["git", "-C", tmp]
                subprocess.run([*git, "init", "-q"], check=True, env=env)
                for path, content in files.items():
                    (Path(tmp) / path).parent.mkdir(parents=True, exist_ok=True)
                    (Path(tmp) / path).write_bytes(content)
                subprocess.run([*git, "add", "-A"], check=True, env=env)
                tree = subprocess.run([*git, "write-tree"], capture_output=True, text=True, check=True, env=env).stdout
                made = subprocess.run([*git, "commit-tree", tree.strip(), "-m", message], capture_output=True,
                                      text=True, check=True, env=env).stdout.strip()
                self.assertEqual(made, commit, message)

    def test_a_version_is_written_as_the_commits_callers_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, "-B", str(SOURCE / "rust_pipeline.py"), "write", tmp], check=True,
                           capture_output=True)
            told = subprocess.run(["git", "-C", tmp, "for-each-ref", "--format=%(refname) %(objectname)"],
                                  capture_output=True, text=True, check=True).stdout.splitlines()
            (_, _, first), (_, files, last) = rust_pipeline.pipeline()
            self.assertEqual(sorted(told), sorted([f"refs/heads/main {last}", f"refs/tags/rust-{first} {first}",
                                                   f"refs/tags/rust-{last} {last}"]))
            listed = subprocess.run(["git", "-C", tmp, "ls-tree", "-r", "--name-only", last], capture_output=True,
                                    text=True, check=True).stdout.split()
            self.assertEqual(sorted(listed), sorted(files))
            self.assertTrue(rust_pipeline.reference().endswith(f"{rust_pipeline.WORKFLOW}@{last}"))


if __name__ == "__main__":
    unittest.main()
