"""Commit the requested paths, push a proposal branch and open its pull
request, both at the repository host (REPOSITORY_HOST_URL, the organization's
variable: GITHUB_SERVER_URL is Brokkr's own origin), Bitbucket, Gitea or GitHub, and
both with PUSH_TOKEN, an access token of the repository's project, whose
pushes and pull requests start workflows. With a repository's own token, or through Brokkr with the
job's, they start nothing. Git presents that token
alone: Brokkr gives no job a credential that pushes on every host, and a
job's own checkout credential is left out. An open pull request is found and
edited through Brokkr's GitHub-compatible API (GITHUB_API_URL, as the runner
sets it) with the job's GITHUB_TOKEN, which the workflow grants
pull-requests: write."""
import argparse
import base64
import json
import os
import subprocess
from pathlib import Path
from urllib import error, request
from urllib.parse import urlencode

GITHUB = "https://github.com"
IDENTITY = ("Update proposals", "proposals@noreply.invalid")


def pulls_url():
    return f"{os.environ['GITHUB_API_URL'].rstrip('/')}/repos/{os.environ['GITHUB_REPOSITORY']}/pulls"


def call(method, url, body=None, token="GITHUB_TOKEN"):
    """The answer to one request, parsed: Brokkr's as the job, or the
    repository host's with PUSH_TOKEN. `token` names the variable holding
    the one sent."""
    headers = {"Authorization": "Bearer " + os.environ[token], "Accept": "application/json"}
    data = None
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    with request.urlopen(request.Request(url, data, method=method, headers=headers), timeout=60) as reply:
        return json.loads(reply.read() or b"null")


def pull_from(branch):
    """The open pull request from `branch` of this repository, as GitHub
    lists it ({"number", "title", "body", ...}), or None."""
    owner = os.environ["GITHUB_REPOSITORY"].split("/")[0]
    query = urlencode({"state": "open", "head": f"{owner}:{branch}", "per_page": 100})
    return next((pr for pr in call("GET", f"{pulls_url()}?{query}") if pr["head"]["ref"] == branch), None)


def on_github():
    return os.environ["REPOSITORY_HOST_URL"] == GITHUB


def api():
    """This repository in the REST API of GitHub or Gitea, which answers as
    GitHub's does; None at Bitbucket, whose Git address ends in /scm and whose
    API is its own."""
    host = os.environ["REPOSITORY_HOST_URL"].rstrip("/")
    if host.endswith("/scm"):
        return None
    return f"{'https://api.github.com' if on_github() else host + '/api/v1'}/repos/{os.environ['GITHUB_REPOSITORY']}"


def open_pull(branch, base, title, body):
    """The number of a pull request opened from `branch` onto `base` at the
    repository host, or None where one is open from it already."""
    repository = os.environ["GITHUB_REPOSITORY"]
    if api():
        number, duplicate = "number", (422, "A pull request already exists for ") if on_github() else (
            409, "pull request already exists for these targets")
        url = api() + "/pulls"
        asked = {"title": title, "body": body, "head": branch, "base": base}
    else:
        number, duplicate = "id", (409, ".DuplicatePullRequestException")
        key, slug = repository.split("/")
        at = {"slug": slug, "project": {"key": key}}
        host = os.environ["REPOSITORY_HOST_URL"].removesuffix("/scm")
        url = f"{host}/rest/api/latest/projects/{key}/repos/{slug}/pull-requests"
        asked = {"title": title, "description": body, "fromRef": {"id": f"refs/heads/{branch}", "repository": at},
                 "toRef": {"id": f"refs/heads/{base}", "repository": at}}
    try:
        return call("POST", url, asked, "PUSH_TOKEN")[number]
    except error.HTTPError as refused:
        status, says = duplicate
        if refused.code == status and says in refused.read().decode():
            return None
        raise


def stands(number, commit):
    """Whether pull request `number` is open and still at `commit`."""
    found = call("GET", f"{api()}/pulls/{number}", token="PUSH_TOKEN")
    return found["state"] == "open" and found["head"]["sha"] == commit


def checked(commit):
    """The checks and statuses of `commit` together: running, failed or
    passed. Gitea has statuses alone. At GitHub, an app that ran nothing leaves
    an empty suite queued for good; the empty one of GitHub's own workflows is
    one about to start."""
    at = f"{api()}/commits/{commit}"
    suites = [s for s in call("GET", at + "/check-suites?per_page=100", token="PUSH_TOKEN")["check_suites"]
              if s["latest_check_runs_count"] or s["app"]["slug"] == "github-actions"] if on_github() else []
    statuses = call("GET", at + "/status", token="PUSH_TOKEN")
    said = statuses["state"] if statuses["total_count"] else "success"
    if said in ("failure", "error") or any(s["status"] == "completed" and s["conclusion"] not in ("success", "neutral", "skipped")
                                           for s in suites):
        return "failed"
    return "passed" if said == "success" and all(s["status"] == "completed" for s in suites) else "running"


def merge(number, commit):
    """Whether pull request `number` was merged at `commit`, as one commit;
    not where it may not be merged, or is no longer at it."""
    method, asked = ("PUT", {"sha": commit, "merge_method": "squash"}) if on_github() else (
        "POST", {"head_commit_id": commit, "Do": "squash"})
    try:
        call(method, f"{api()}/pulls/{number}/merge", asked, "PUSH_TOKEN")
        return True
    except error.HTTPError as refused:
        if refused.code in (405, 409):
            return False
        raise


def pull_page(number):
    """Where a person reads pull request `number`."""
    repository = os.environ["GITHUB_REPOSITORY"]
    if on_github():
        return f"{GITHUB}/{repository}/pull/{number}"
    shown = os.environ.get("REPOSITORY_HOST_PUBLIC") or os.environ["REPOSITORY_HOST_URL"].removesuffix("/scm")
    if api():
        return f"{shown}/{repository}/pulls/{number}"
    key, slug = repository.split("/")
    return f"{shown}/projects/{key}/repos/{slug}/pull-requests/{number}/overview"


def git_header(token):
    """`token` as the repository host's git takes it: GitHub's and Gitea's as
    a password alone."""
    if api():
        return "Authorization: Basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return "Authorization: Bearer " + token


def git(*args, env=None):
    name, email = IDENTITY
    done = subprocess.run(["git", "-c", f"user.name={name}", "-c", f"user.email={email}", *args],
                          env=env, capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"git {args[0]} failed: {(done.stderr or done.stdout).strip()}")
    return done.stdout


def host_env(token):
    """Git's environment with `token` for the repository host. The job's
    checkout credential is left out; this one, in the environment rather than
    git's arguments, is the only one sent."""
    at = f"http.{os.environ['REPOSITORY_HOST_URL'].removesuffix('/scm')}/.extraheader"
    return {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_")},
            "GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": at, "GIT_CONFIG_VALUE_0": "",
            "GIT_CONFIG_KEY_1": at, "GIT_CONFIG_VALUE_1": git_header(token)}


def taken_over(branch, token):
    """Whether the newest commit of `branch` at the repository host, read with
    `token`, is not a proposal's own: someone works on it, and it is theirs."""
    url = f"{os.environ['REPOSITORY_HOST_URL']}/{os.environ['GITHUB_REPOSITORY']}"
    git("fetch", "-q", "--no-tags", url, f"refs/heads/{branch}", env=host_env(token))
    return git("log", "-1", "--format=%ce", "FETCH_HEAD").strip() != IDENTITY[1]


def submit(branch, title, summary, paths, replace=False, tested=None):
    """The pull request's number, or None when nothing changed. A pull request
    already open from `branch` is kept; with `replace`, it takes this title and
    summary too. `tested` is the tests this change passed: the `commit` they ran
    on it at, and what a status says of them. A host shows a pull request the
    statuses of its own commit alone, so the one proposed gets this status, where
    it is the very code tested: the default branch has not moved since."""
    summary = summary.read_text().strip() or "The agent gave no summary."
    event = json.load(open(os.environ["GITHUB_EVENT_PATH"]))
    repository = os.environ["GITHUB_REPOSITORY"]
    server = os.environ["REPOSITORY_HOST_URL"]
    base = (event.get("repository") or {}).get("default_branch") or "main"
    git("add", "-A", "--", *paths)
    if not git("diff", "--cached", "--name-only", "--", *paths).strip():
        print("nothing changed: no pull request")
        return
    git("commit", "-q", "--only", "-m", title, "--", *paths)
    change = git("rev-parse", "HEAD").strip()
    env = host_env(os.environ["PUSH_TOKEN"])
    url, ref = f"{server}/{repository}", f"refs/heads/{branch}"
    # Onto the default branch as it is now, which may have moved since this
    # job's commit: GitHub refuses a branch with older workflow files than its.
    git("fetch", "-q", url, f"refs/heads/{base}", env=env)
    git("checkout", "-q", "-B", branch, "FETCH_HEAD")
    onto = git("rev-parse", "HEAD").strip()
    git("cherry-pick", change)
    mode = "--no-force"
    if replace:
        remote = git("ls-remote", url, ref, env=env).split()
        mode = f"--force-with-lease={ref}:{remote[0] if remote else ''}"
    git("push", mode, url, f"HEAD:{ref}", env=env)
    print("pushed", branch)
    if tested and api() and onto == tested["commit"]:
        call("POST", f"{api()}/statuses/{git('rev-parse', 'HEAD').strip()}",
             {"state": "success", **{k: tested[k] for k in ("context", "description", "target_url")}}, "PUSH_TOKEN")
    body = summary[:30000]
    made = open_pull(branch, base, title, body)
    if made is not None:
        print("opened pull request", made)
        return made
    found = pull_from(branch)
    print("pull request", found["number"], "from", branch, "is already open; its branch now holds this change")
    if replace:
        call("PATCH", f"{pulls_url()}/{found['number']}", {"title": title, "body": body})
    return found["number"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replace", action="store_true", help="replace the existing proposal branch")
    parser.add_argument("branch")
    parser.add_argument("title")
    parser.add_argument("summary", type=Path)
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    submit(args.branch, args.title, args.summary, args.paths, args.replace)
