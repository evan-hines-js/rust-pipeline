"""The Rust pipeline as its callers and its own workflows pin it: by a commit
of this repository.

The workflows run this repository's actions at a commit named in them. A
commit cannot name itself, so a change to the actions is two commits: the
actions', then the one that has the workflows name it. Push both together.

Usage: python3 -B rust_pipeline.py pin        have the workflows name the
                                              last commit that changed the
                                              actions
       python3 -B rust_pipeline.py reference  print what callers pin
"""
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOSITORY = "evan-hines-js/rust-pipeline"
ACTIONS = ".github/actions"
# Its reusable workflows.
WORKFLOW = ".github/workflows/rust.yml"
WATCH = ".github/workflows/update-watch.yml"
REVIEW = ".github/workflows/code-review.yml"
EXPLAIN = ".github/workflows/explain-failure.yml"
WORKFLOWS = (WORKFLOW, WATCH, REVIEW, EXPLAIN)
# How a workflow names one of the actions: the action, and the commit.
USED = re.compile(rf"(uses: {REPOSITORY}/{re.escape(ACTIONS)}/([\w-]+)@)([0-9a-f]{{40}})")


def last(*paths):
    """The last commit that changed any of `paths`."""
    return subprocess.run(["git", "-C", str(HERE), "log", "-1", "--format=%H", "--", *paths],
                          check=True, stdout=subprocess.PIPE, text=True).stdout.strip()


def reference(workflow=WORKFLOW):
    """What a caller's `uses:` names: this version of `workflow`."""
    return f"{REPOSITORY}/{workflow}@{last(ACTIONS, *WORKFLOWS)}"


def action(name):
    """What a workflow's step `uses:` names: this version of one action."""
    return f"{REPOSITORY}/{ACTIONS}/{name}@{last(ACTIONS)}"


def main(argv):
    if argv == ["reference"]:
        return print("\n".join(map(reference, WORKFLOWS)))
    if argv == ["pin"]:
        commit = last(ACTIONS)
        for path in WORKFLOWS:
            file = HERE / path
            file.write_text(USED.sub(rf"\g<1>{commit}", file.read_text()))
        return print(f"the workflows run the actions of {commit}")
    raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
