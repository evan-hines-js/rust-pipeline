"""Post a review to its Bitbucket pull request: post.py REVIEW DIFF.

REVIEW is what the agent answered: one JSON object, {"summary", "comments":
[{"path", "line", "severity", "body"}]}. Its summary becomes one comment on
the pull request, and each comment on a line the diff shows becomes an
inline comment there; any other is listed in the summary. An answer that is
not that JSON is posted as it is. It posts to Bitbucket at REPOSITORY_HOST_URL
(the organization's variable: GITHUB_SERVER_URL is Brokkr's own origin) with
the job's checkout token for Bitbucket, from the job's git configuration. The
pool's sandbox policy should let only this interpreter reach Bitbucket's
comment endpoint for this repository. Standard library only.
"""
import json
import os
import re
import sys
from urllib import request

MARK = "### Code review"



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

def answer(text):
    """The agent's JSON object, or None if it gave none."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        return None
    try:
        found = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return found if isinstance(found, dict) and isinstance(found.get("summary"), str) else None


def shown_lines(diff):
    """{path: {line: "ADDED" or "CONTEXT"}}: the new-file lines the diff shows."""
    shown, path, line = {}, None, 0
    for text in diff.splitlines():
        if text.startswith("+++ "):
            name = text[4:].split("\t")[0]
            path = None if name == "/dev/null" else re.sub(r"^b/", "", name)
            shown.setdefault(path, {})
        elif text.startswith("@@"):
            line = int(re.match(r"@@ -\S+ \+(\d+)", text).group(1))
        elif path and text.startswith("+"):
            shown[path][line] = "ADDED"
            line += 1
        elif path and text.startswith(" "):
            shown[path][line] = "CONTEXT"
            line += 1
    return shown


def post(api, token, body):
    sent = request.Request(api, json.dumps(body).encode(), method="POST",
                           headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with request.urlopen(sent, timeout=60) as reply:
        return json.loads(reply.read())


def main():
    review_path, diff_path = sys.argv[1:3]
    event = json.load(open(os.environ["GITHUB_EVENT_PATH"]))
    key, slug = event["repository"]["full_name"].split("/")
    number = event["pull_request"]["number"]
    origin = os.environ["REPOSITORY_HOST_URL"].removesuffix("/scm")
    api = f"{origin}/rest/api/latest/projects/{key}/repos/{slug}/pull-requests/{number}/comments"
    token = checkout_token(os.environ)
    if not os.path.exists(review_path):
        print("no review to post: no AI provider configured")
        return
    text = open(review_path).read()
    found = answer(text)
    footer = (f"\n\n_AI review (model: {os.environ.get('AI_MODEL') or 'unnamed'}), by opencode in a Playlet sandbox, "
              f"run {os.environ.get('GITHUB_RUN_ID', '?')}_")
    if found is None:
        post(api, token, {"text": f"{MARK}\n\n{text.strip() or 'The agent gave no review.'}{footer}"})
        print("posted the agent's answer as it is")
        return
    shown = shown_lines(open(diff_path).read())
    inline, listed = [], []
    for comment in found.get("comments") or []:
        try:
            path, line = comment["path"].removeprefix("b/"), int(comment["line"])
            body = f"**{comment.get('severity', 'note')}**: {comment['body']}"
        except (KeyError, TypeError, ValueError):
            continue
        kind = shown.get(path, {}).get(line)
        (inline if kind else listed).append((path, line, kind, body))
    summary = f"{MARK}\n\n{found['summary'].strip()}"
    if listed:
        summary += "\n\n" + "\n".join(f"- `{p}:{n}` {b}" for p, n, _, b in listed)
    if inline:
        summary += f"\n\n{len(inline)} inline comment{'s' if len(inline) != 1 else ''} below."
    made = post(api, token, {"text": summary + footer})
    print("posted the summary, comment", made["id"])
    for path, line, kind, body in inline:
        made = post(api, token, {"text": body, "anchor": {"path": path, "line": line, "lineType": kind,
                                                           "fileType": "TO", "diffType": "EFFECTIVE"}})
        print(f"posted {path}:{line}, comment", made["id"])


if __name__ == "__main__":
    main()
