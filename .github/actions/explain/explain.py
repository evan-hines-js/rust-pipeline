"""Failure explanations: read a run's failed logs, and keep the pull
request's one explanation of them current. Standard library only.

  explain.py read DIR   the run's failed jobs, through the job's own
                        GITHUB_API_URL (its `actions: read`): each one's log
                        tail around its failure, redacted, into DIR/failures.md,
                        and DIR/state.json; `failed=true|false` to GITHUB_OUTPUT
  explain.py redact     stdin to stdout, redacted
  explain.py post DIR   with the job's checkout token for Bitbucket, at
                        REPOSITORY_HOST_URL (the organization's variable;
                        GITHUB_SERVER_URL is Brokkr's own origin): a failed
                        run's explanation (DIR/explanation.md, from ask.sh)
                        posted on the pull request, or the earlier one updated
                        in place; a passing run's earlier one deleted, or
                        marked resolved where it has replies. Either way, the
                        job's outputs (failure_kind, failure_headline,
                        failure_report, ai_model) to GITHUB_OUTPUT, and the
                        explanation to GITHUB_STEP_SUMMARY where it is set

Neither ever fails its step: what it could not do, it says, and exits 0.
Credentials are read from the environment and sent in headers; no URL is
printed, since the job's API URL carries its credential.
"""
import json
import os
import re
import sys
from pathlib import Path
from urllib import error, request

# The hidden line that finds the pull request's explanation again: a
# Markdown link reference, which renders as nothing.
MARKER = "[//]: # (failure-explanation)"
TITLE = "### AI explanation (model: {model})"
# How much of each failed job's log is read: the lines up to its last
# error and a few after, at most this many.
TAIL = 300
AFTER = 20
# At most this many failed jobs are read, and this much of each.
MOST_JOBS = 4
MOST_BYTES = 24_000
# How much of the model's answer is posted.
MOST_ANSWER = 3_000
# What the model says the failure is: the change's own (`app`), the CI
# platform's (`platform`), or neither it can tell; and its one-line headline.
KINDS = ("app", "platform", "unknown")
MOST_HEADLINE = 200
LABEL = re.compile(r"^[*_#>\s-]*(kind|headline)[*_\s]*:[*_\s]*(.*?)[*_\s]*$", re.I)
CONCLUDED = ("failure", "timed_out")
# The runner's timestamp before each line.
STAMP = re.compile(r"^\ufeff?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z ")
ERROR = re.compile(r"##\[error\]|\berror\b|\bFAILED\b|\bfailed\b|Traceback|panicked", re.I)

# What a secret looks like in a log, after the runner's own masking:
# Brokkr's server redaction (crates/brokkr/src/core/logging/redact.rs), in
# Python, and the tokens of the hosts and models it meets.
MASK = "[redacted]"
SECRET_NAME = r"[\w.-]*(?:token|secret|password|passwd|pwd|apikey|api_key|api-key|signature|credential)"
REDACTIONS = (
    # A URL's user:password@.
    (re.compile(r"(://)[^/@\s\"'\\?#]+@"), r"\1" + MASK + "@"),
    # Authorization headers and schemes.
    (re.compile(r"(?i)\b((?:proxy-)?authorization|cookie|set-cookie|x-api-key)(\s*[:=]\s*)[^\r\n\"\\]+"),
     r"\1\2" + MASK),
    (re.compile(r"(?i)\b(bearer|basic|token|remoteauth|negotiate)(\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1\2" + MASK),
    # name=value and "name": "value".
    (re.compile(r"(?i)\b(" + SECRET_NAME + r")(=)[^\s&\"\\,;)\]}<>]+"), r"\1\2" + MASK),
    (re.compile(r"(?i)\b(" + SECRET_NAME + r")(\\?\"?\s*:\s*\\?\"?)[^\"\\\r\n\s]{4,}"), r"\1\2" + MASK),
    # Shapes: a JWT, the hosts' and the model's tokens, an AWS key id, a PEM key.
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), MASK),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"), MASK),
    (re.compile(r"\bBBDC-[A-Za-z0-9+/=_-]{20,}"), MASK),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), MASK),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), MASK),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), MASK),
)


def redact(text):
    """`text` with everything secret-shaped masked."""
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def tail(log, most=TAIL, after=AFTER):
    """The lines of a job's log around its failure, without the runner's
    timestamps: up to `after` lines past its last error line, and as many
    before it as make `most`; the last `most` lines if none is an error."""
    lines = [STAMP.sub("", line) for line in log.splitlines()]
    errors = [n for n, line in enumerate(lines) if ERROR.search(line)]
    end = min(len(lines), errors[-1] + 1 + after) if errors else len(lines)
    return lines[max(0, end - most):end]


def failed(jobs):
    """The jobs that failed, as GitHub lists them, and each one's failed steps."""
    return [{"id": job["id"], "name": job["name"], "conclusion": job["conclusion"],
             "url": job.get("html_url"),
             "steps": [s["name"] for s in job.get("steps") or [] if s.get("conclusion") in CONCLUDED]}
            for job in jobs if job.get("status") == "completed" and job.get("conclusion") in CONCLUDED]


def prompt(failures, logs):
    """What the model reads: each failed job, its failed steps, and its log
    tail, redacted."""
    parts = []
    for job in failures[:MOST_JOBS]:
        steps = ", ".join(job["steps"]) or "none reported"
        text = "\n".join(logs.get(job["id"], []))[-MOST_BYTES:]
        parts.append(f"## Job `{job['name']}`: {job['conclusion']}\nFailed steps: {steps}\n\n"
                     f"```text\n{text}\n```\n")
    if len(failures) > MOST_JOBS:
        parts.append(f"{len(failures) - MOST_JOBS} more failed jobs are not shown.\n")
    return redact("\n".join(parts))


# --- reading the run, as the job may ---------------------------------------


class Api:
    """The job's own GitHub-compatible API, at GITHUB_API_URL, with the
    job's own token (GITHUB_TOKEN) in the Authorization header."""

    def __init__(self, base, repository, token):
        self.base, self.repository, self.token = base.rstrip("/"), repository, token

    def get(self, path):
        sent = request.Request(f"{self.base}/repos/{self.repository}{path}",
                               headers={"Accept": "application/vnd.github+json",
                                        "Authorization": "Bearer " + self.token})
        with request.urlopen(sent, timeout=60) as reply:
            return reply.read().decode("utf-8", "replace")

    def jobs(self, run):
        found, page = [], 1
        while True:
            listed = json.loads(self.get(f"/actions/runs/{run}/jobs?per_page=100&page={page}"))
            found += listed["jobs"]
            if not listed["jobs"] or len(found) >= listed["total_count"]:
                return found
            page += 1

    def log(self, job):
        return self.get(f"/actions/jobs/{job}/logs")


def read(directory, env=os.environ, api=None):
    """Write what failed to `directory`: state.json, and failures.md when
    anything did. Whether anything failed."""
    api = api or Api(env["GITHUB_API_URL"], env["GITHUB_REPOSITORY"], env["GITHUB_TOKEN"])
    jobs = api.jobs(env["GITHUB_RUN_ID"])
    failures = failed(jobs)
    run_url = next((job.get("html_url") for job in jobs if job.get("html_url")), None)
    logs = {}
    for job in failures[:MOST_JOBS]:
        try:
            logs[job["id"]] = tail(api.log(job["id"]))
        except (error.URLError, OSError) as why:
            logs[job["id"]] = [f"(its log could not be read: {reason(why)})"]
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "state.json").write_text(json.dumps({"failed": bool(failures), "run_url": run_url,
                                                      "jobs": failures}))
    if failures:
        (directory / "failures.md").write_text(prompt(failures, logs))
    return bool(failures)


# --- the pull request's comment ---------------------------------------------


class Bitbucket:
    """The pull request's comments, through Bitbucket Data Center's REST API,
    with the job's own token in the Authorization header."""

    def __init__(self, origin, key, slug, number, token):
        self.base = f"{origin}/rest/api/latest/projects/{key}/repos/{slug}/pull-requests/{number}"
        self.token = token

    def __call__(self, method, path, body=None):
        sent = request.Request(self.base + path, None if body is None else json.dumps(body).encode(),
                               method=method, headers={"Authorization": "Bearer " + self.token,
                                                       "Content-Type": "application/json",
                                                       "Accept": "application/json"})
        try:
            with request.urlopen(sent, timeout=60) as reply:
                text = reply.read()
                return reply.status, json.loads(text) if text else None
        except error.HTTPError as refused:
            return refused.code, None


def earlier(bitbucket):
    """The pull request's explanation, as Bitbucket has it, or None."""
    start = 0
    while True:
        status, page = bitbucket("GET", f"/activities?limit=100&start={start}")
        if status != 200:
            raise RuntimeError(f"Bitbucket answered {status} listing the pull request's comments")
        for activity in page["values"]:
            comment = activity.get("comment") or {}
            if activity.get("action") == "COMMENTED" and MARKER in comment.get("text", ""):
                return comment
        if page.get("isLastPage", True):
            return None
        start = page["nextPageStart"]


def body(explanation, run_url, model):
    """The comment: marked, titled with the model that wrote it, and saying
    where the run is."""
    run = f"[the failed run]({run_url})" if run_url else "the failed run"
    return (f"{MARKER}\n{TITLE.format(model=model or 'unnamed')}\n\n_An automated explanation of {run}'s logs. "
            f"It can be wrong: the logs are the record._\n\n{explanation}")


def upsert(bitbucket, text):
    """Post `text` as the pull request's explanation, or update the one
    already there in place: what was done."""
    found = earlier(bitbucket)
    if found:
        status, _ = bitbucket("PUT", f"/comments/{found['id']}", {"version": found["version"], "text": text})
        if status == 200:
            return f"updated comment {found['id']}"
    status, made = bitbucket("POST", "/comments", {"text": text})
    if status not in (200, 201):
        raise RuntimeError(f"Bitbucket answered {status} posting the explanation")
    return f"posted comment {made['id']}"


def resolve(bitbucket):
    """The run passed: delete the pull request's explanation, or where
    replies keep it, mark it resolved. What was done."""
    found = earlier(bitbucket)
    if not found:
        return "no earlier explanation"
    status, _ = bitbucket("DELETE", f"/comments/{found['id']}?version={found['version']}")
    if status in (200, 204):
        return f"deleted comment {found['id']}"
    text = re.sub(r"^### AI explanation \(model: [^)\n]*\)", "### Resolved: a later run passed", found["text"],
                  count=1, flags=re.M)
    status, _ = bitbucket("PUT", f"/comments/{found['id']}",
                          {"version": found["version"], "text": text, "state": "RESOLVED"})
    if status != 200:
        raise RuntimeError(f"Bitbucket answered {status} resolving comment {found['id']}")
    return f"resolved comment {found['id']}"


def parse(text):
    """(kind, headline, explanation) of the model's answer: its `Kind:` and
    `Headline:` lines, kind one of KINDS (else unknown), headline one masked
    line of at most MOST_HEADLINE characters, and the rest."""
    found, rest = {}, []
    for line in text.strip().splitlines():
        label = LABEL.match(line) if len(found) < 2 and not rest else None
        if label:
            found[label.group(1).lower()] = label.group(2).strip()
        elif rest or line.strip():
            rest.append(line)
    kind = found.get("kind", "").lower()
    headline = " ".join(redact(found.get("headline", "")).split())[:MOST_HEADLINE]
    return (kind if kind in KINDS else "unknown"), headline, "\n".join(rest).strip()


def answer(directory):
    """The model's (kind, headline, explanation), redacted and bounded, or
    None."""
    path = directory / "explanation.md"
    kind, headline, text = parse(path.read_text()) if path.exists() else ("unknown", "", "")
    if not text:
        return None
    if len(text) > MOST_ANSWER:
        text = text[:MOST_ANSWER].rsplit("\n", 1)[0] + "\n\n_(cut short)_"
    return kind, headline, redact(text)


def outputs(directory):
    """The job's outputs: what the model says failed, and which model;
    failure_report is empty, as no HTML report is uploaded."""
    model_path = directory / "model"
    model = model_path.read_text().strip() if model_path.exists() else ""
    found = answer(directory)
    kind, headline = found[:2] if found else ("unknown", "")
    return {"failure_kind": kind, "failure_headline": headline, "failure_report": "", "ai_model": model}


def record(directory, env):
    """The job's outputs to GITHUB_OUTPUT, and the explanation to
    GITHUB_STEP_SUMMARY, each where it is set."""
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a") as out:
            for name, value in outputs(directory).items():
                out.write(f"{name}={value}\n")
    found = answer(directory)
    if env.get("GITHUB_STEP_SUMMARY") and found:
        state = json.loads((directory / "state.json").read_text())
        with open(env["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write(body(found[2], state.get("run_url"), outputs(directory)["ai_model"])
                          .removeprefix(MARKER + "\n") + "\n")


def checkout_token(env):
    """The job's Bitbucket token: the one its checkout presents, which the
    job's git configuration sends as `Authorization: Bearer` for its
    repository (github.token is the job's token for Brokkr's API)."""
    for n in range(int(env.get("GIT_CONFIG_COUNT", "0"))):
        if env.get(f"GIT_CONFIG_KEY_{n}", "").endswith(".extraheader"):
            scheme, _, token = env.get(f"GIT_CONFIG_VALUE_{n}", "").partition(": ")[2].partition(" ")
            if scheme.lower() == "bearer" and token:
                return token
    raise RuntimeError("the job's git configuration holds no Bitbucket token")


def post(directory, env=os.environ, bitbucket=None):
    """What was done on the pull request."""
    state = json.loads((directory / "state.json").read_text())
    if bitbucket is None:
        event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
        key, slug = event["repository"]["full_name"].split("/")
        origin = env["REPOSITORY_HOST_URL"].removesuffix("/scm")
        bitbucket = Bitbucket(origin, key, slug, event["pull_request"]["number"], checkout_token(env))
    if not state["failed"]:
        return resolve(bitbucket)
    found = answer(directory)
    if found is None:
        return "no explanation to post: no AI provider configured, or the model gave none (see the step before)"
    return upsert(bitbucket, body(found[2], state["run_url"], env.get("AI_MODEL")))


def reason(why):
    """Why a request failed, without its URL."""
    if isinstance(why, error.HTTPError):
        return f"HTTP {why.code}"
    if isinstance(why, error.URLError):
        return str(why.reason)
    return type(why).__name__


def main(argv, env=os.environ):
    if argv[1:] == ["redact"]:
        sys.stdout.write(redact(sys.stdin.read()))
        return 0
    what, directory = argv[1], Path(argv[2])
    try:
        if what == "read":
            any_failed = read(directory, env)
            print("failed jobs found" if any_failed else "no job failed")
            if env.get("GITHUB_OUTPUT"):
                with open(env["GITHUB_OUTPUT"], "a") as out:
                    out.write(f"failed={'true' if any_failed else 'false'}\n")
        elif what == "post":
            try:
                record(directory, env)
            finally:
                print(post(directory, env))
        else:
            raise SystemExit(f"unknown command {what}: read or post")
    except (error.URLError, OSError, RuntimeError, KeyError, ValueError) as why:
        # Informative only: say why, and leave the pipeline as it was.
        print(f"::warning::failure explanation: {what} did nothing: {reason(why) if isinstance(why, OSError) else why}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
