"""Write the SLSA v1 build provenance predicate for this job, for stock
actions/attest to sign (predicate-type https://slsa.dev/provenance/v1,
predicate-path the file written here).

It is the predicate actions/attest-build-provenance builds
(@actions/attest's buildSLSAProvenancePredicate, buildType
https://actions.github.io/buildtypes/workflow/v1), field for field, from the
same source: the claims of this job's own ID token. That action cannot run
on a server other than github.com or a *.ghe.com tenant (its issuer lookup
refuses any other GITHUB_SERVER_URL before it builds anything), while
actions/attest's signing takes Fulcio and the timestamp authority from any
server. The claims, not the environment, carry job_workflow_ref, the
reusable workflow that is building, which is the builder's id.

The token is read, not verified: it comes straight from the runner's token
endpoint, and what it says is bound again by the signing certificate that
Fulcio issues for a token of the same job. Its issuer must be this server's
(GITHUB_SERVER_URL/oidc/...), so a predicate never names another.

The one predicate builder: the provenance action carries a copy of this file
(rust_pipeline.py), as may any other that signs provenance on Brokkr.

What else the build was made from, which that action has no way to say, is
named in DEPENDENCIES: one "URI sha256:HEX" a line, each added to
resolvedDependencies after the run's own commit, which stays first. A job
names only what it checked against that digest.

Usage: predicate.py FILE [DEPENDENCIES]
  needs `permissions: id-token: write` (ACTIONS_ID_TOKEN_REQUEST_URL and
  ACTIONS_ID_TOKEN_REQUEST_TOKEN) and GITHUB_SERVER_URL
"""
import base64
import json
import os
import re
import sys
from urllib import parse, request

SLSA_PROVENANCE = "https://slsa.dev/provenance/v1"
BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
AUDIENCE = "nobody"
REQUIRED = ("iss", "ref", "sha", "repository", "event_name", "job_workflow_ref", "workflow_ref",
            "repository_id", "repository_owner_id", "runner_environment", "run_id", "run_attempt")


def claims(env):
    """This job's ID token's claims, for audience `nobody` as
    @actions/attest asks, refused unless every claim it reads is there and
    the issuer is this server's."""
    url, token = env.get("ACTIONS_ID_TOKEN_REQUEST_URL"), env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not token:
        raise SystemExit("predicate.py: no ID token for this job: give it `permissions: id-token: write`")
    separator = "&" if parse.urlsplit(url).query else "?"
    asked = request.Request(f"{url}{separator}audience={AUDIENCE}", headers={"authorization": f"bearer {token}"})
    with request.urlopen(asked, timeout=30) as reply:
        jwt = json.load(reply)["value"]
    payload = jwt.split(".")[1]
    found = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    missing = [name for name in REQUIRED if name not in found]
    if missing:
        raise SystemExit(f"predicate.py: the ID token lacks {', '.join(missing)}")
    server = env["GITHUB_SERVER_URL"].rstrip("/")
    if not str(found["iss"]).startswith(f"{server}/oidc/"):
        raise SystemExit(f"predicate.py: the ID token's issuer {found['iss']} is not {server}'s")
    return found


def dependencies(text):
    """The resolvedDependencies `text` names, one "URI sha256:HEX" a line,
    refused unless every line is one and none comes twice."""
    found = []
    for line in filter(None, map(str.strip, text.splitlines())):
        said = re.fullmatch(r"([a-z][a-z0-9+.-]*:[^\s]+) sha256:([0-9a-f]{64})", line)
        if not said:
            raise SystemExit(f'predicate.py: a dependency is "URI sha256:HEX", not {line!r}')
        one = {"uri": said[1], "digest": {"sha256": said[2]}}
        if one in found:
            raise SystemExit(f"predicate.py: {said[1]} is named twice")
        found.append(one)
    return found


def predicate(server, c, more=()):
    """The predicate buildSLSAProvenancePredicate builds from `c`, with the
    dependencies `more` after its own."""
    server = server.rstrip("/")
    path = c["workflow_ref"].replace(f"{c['repository']}/", "", 1).split("@")[0]
    return {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {"workflow": {"ref": c["ref"], "repository": f"{server}/{c['repository']}",
                                                "path": path}},
            "internalParameters": {"github": {"event_name": c["event_name"], "repository_id": c["repository_id"],
                                              "repository_owner_id": c["repository_owner_id"],
                                              "runner_environment": c["runner_environment"]}},
            "resolvedDependencies": [{"uri": f"git+{server}/{c['repository']}@{c['ref']}",
                                      "digest": {"gitCommit": c["sha"]}}, *more]},
        "runDetails": {
            "builder": {"id": f"{server}/{c['job_workflow_ref']}"},
            "metadata": {"invocationId":
                         f"{server}/{c['repository']}/actions/runs/{c['run_id']}/attempts/{c['run_attempt']}"}}}


def main(argv, env):
    if len(argv) not in (1, 2):
        raise SystemExit(__doc__)
    more = dependencies(argv[1] if len(argv) == 2 else "")
    with open(argv[0], "w") as out:
        json.dump(predicate(env["GITHUB_SERVER_URL"], claims(env), more), out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main(sys.argv[1:], os.environ)
