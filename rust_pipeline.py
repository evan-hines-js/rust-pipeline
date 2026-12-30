"""The Rust pipeline as a Git host publishes it: files, each version named by
its content alone.

A caller pins the pipeline by commit, so the commit has to be known before
anything is pushed. A version is two commits with no parent and a fixed
author and date: the actions, then the workflows, whose references to their
actions (`@000...0` in the source) name the first. The same source makes the
same two commits anywhere.

  pipeline()    [(message, {path: bytes}, commit)]: the actions, with the
                scripts they run copied beside each action.yml, then the
                workflows
  shared()      the scripts alone, at the paths the signing and verifying
                actions read them from, for another set of actions that signs
                or verifies on Brokkr
  write()       a version as commits of a local Git repository, tagged

The workflows and actions name each other as PIPELINES/rust, the
repository Brokkr's action source serves them from.

Usage: python3 -B rust_pipeline.py pin        print the references callers pin
       python3 -B rust_pipeline.py write DIR  make DIR a Git repository
                                              holding the version, tagged
                                              rust-COMMIT, main at it: push
                                              it to PIPELINES/rust
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE / "scripts"
# Where it is published, and its reusable workflows.
KEY, SLUG = "PIPELINES", "rust"
WORKFLOW = ".github/workflows/rust.yml"
WATCH = ".github/workflows/update-watch.yml"
REVIEW = ".github/workflows/code-review.yml"
EXPLAIN = ".github/workflows/explain-failure.yml"
WORKFLOWS = (WORKFLOW, WATCH, REVIEW, EXPLAIN)
# The scripts any signing or verifying action runs, each beside its action.yml.
SHARED = {".github/actions/provenance/predicate.py": "predicate.py",
          ".github/actions/provenance/attach.sh": "attach.sh",
          ".github/actions/sign/sigstore.py": "sigstore.py",
          ".github/actions/verify/sigstore.py": "sigstore.py"}
# The two commits' messages.
NAME, ACTIONS = "The Rust pipeline", "The Rust pipeline's actions"
# How a workflow names its own actions in source: replaced by their commit.
UNPUBLISHED = "0" * 40
AUTHOR = ("Brokkr pipelines", "pipelines@noreply.invalid", "1767225600 +0000")


def git_object(kind, body):
    return hashlib.sha1(b"%s %d\0" % (kind.encode(), len(body)) + body).hexdigest()


def git_tree(files):
    """The Git tree id of {path: bytes}, every file mode 100644."""
    entries = {}
    for path, content in files.items():
        head, _, rest = path.partition("/")
        entries.setdefault(head, {} if rest else content)
        if rest:
            entries[head][rest] = content
    rows = []
    for name, value in entries.items():
        if isinstance(value, dict):
            rows.append((name + "/", b"40000 %s\0" % name.encode() + bytes.fromhex(git_tree(value))))
        else:
            rows.append((name, b"100644 %s\0" % name.encode() + bytes.fromhex(git_object("blob", value))))
    return git_object("tree", b"".join(row for _, row in sorted(rows)))


def commit_id(files, message):
    """The commit of `files` alone, with no parent: named by its content."""
    name, email, date = AUTHOR
    return git_object("commit", (f"tree {git_tree(files)}\nauthor {name} <{email}> {date}\n"
                                 f"committer {name} <{email}> {date}\n\n{message}\n").encode())


def shared():
    """{path in an actions repository: bytes} of the scripts in SHARED."""
    return {path: (SCRIPTS / name).read_bytes() for path, name in SHARED.items()}


def pipeline():
    """This pipeline as published: [(message, files, commit)], its actions
    first, with the scripts they run beside them, then its workflows naming
    the actions by that first commit."""
    actions = {str(p.relative_to(HERE)): p.read_bytes() for p in sorted((HERE / ".github/actions").rglob("*"))
               if p.is_file() and "__pycache__" not in p.parts}
    actions.update(shared())
    actions[".github/actions/deploy/deploy.sh"] = (SCRIPTS / "deploy.sh").read_bytes()
    first = commit_id(actions, ACTIONS)
    files = {**actions, **{path: (HERE / path).read_bytes().replace(UNPUBLISHED.encode(), first.encode())
                           for path in WORKFLOWS}}
    return [(ACTIONS, actions, first), (NAME, files, commit_id(files, NAME))]


def reference(workflow=WORKFLOW):
    """What a caller's `uses:` names: this version of `workflow`."""
    return f"{KEY}/{SLUG}/{workflow}@{pipeline()[-1][2]}"


def write(directory, commits, slug=SLUG):
    """`commits`, as published() names them, made in a new Git repository at
    `directory`: each tagged `slug`-COMMIT, main at the last. Refused if Git
    names one other than its content does."""
    root = Path(directory)
    name, email, date = AUTHOR
    env = {**os.environ, "GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_AUTHOR_DATE": date,
           "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email, "GIT_COMMITTER_DATE": date}

    def git(*args):
        return subprocess.run(["git", "-C", str(root), *args], env=env, check=True,
                              stdout=subprocess.PIPE, text=True).stdout.strip()
    git("init", "-q")
    for message, files, commit in commits:
        git("rm", "-rq", "--cached", "--ignore-unmatch", ".")
        for path, content in files.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(content)
        git("add", "-f", *files)
        made = git("commit-tree", git("write-tree"), "-m", message)
        if made != commit:
            raise RuntimeError(f"git made {made}, not the content's commit {commit}")
        git("update-ref", f"refs/tags/{slug}-{commit}", commit)
    git("update-ref", "refs/heads/main", commits[-1][2])


def main(argv):
    if argv == ["pin"]:
        return print("\n".join(map(reference, WORKFLOWS)))
    if len(argv) == 2 and argv[0] == "write":
        target = Path(argv[1])
        target.mkdir(parents=True, exist_ok=True)
        if any(target.iterdir()):
            raise SystemExit(f"{target} is not empty")
        write(target, pipeline())
        return print(reference())
    raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
