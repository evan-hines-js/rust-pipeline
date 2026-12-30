"""The update watch. Daily, or when a caller asks for it, each
watched target's dependencies are read from its manifests, in each package
ecosystem it uses (ecosystems.py: Maven, npm, pip, Cargo and the Rust
toolchain), and compared with two sources, each catching what the other
misses: OSV's advisories, and the newer releases in the ecosystem's registry.
An application's own failed checks (tests, source and image scans), where a
job before the scan leaves them, join them. What a release fixes becomes the target's one plan; one patch, made in a
Playlet sandbox (by the ecosystem's own tool where the change is mechanical, a
lockfile or a pinned toolchain, by the AI provider where code must change), is built
and tested with the project's own tests in a fresh one, reviewed, and
proposed for a person to merge. The ecosystem decides only what is read, what
a patch may touch and which tests run; every step is the same for all.

A target is the calling repository, an application (kind "app"), or
each mirror this organization's sync keeps with a `watch` entry in
mirrors.json (kind "mirrors"). Only the plan's reach and the delivery differ:
- an application takes every newer release, and repairs for its failed
  checks; its pull request is on its own repository, from updates/<name>;
- a mirror keeps a pinned release, so it takes only what fixes an advisory,
  each the least release that does; its pull request, in this sync
  repository from updates/<slug>, adds the patch to the mirror's series.
An application whose build needs a pinned tree beside its own (one built
against another product's, by relative path, say) declares it in the
caller's `trees`: the scan fetches it from the target's own repository, checks its
tree, and ships it in the snapshot; the sandboxes place it where the build
looks, and fetch nothing. A Cargo workspace with packages whose tests need more
than a sandbox gives names them in `untested`: the tests leave them out, and
the pull request says so.

A target has one branch. A pull request open from it with the same plan is
left alone; a new plan replaces its branch, title and description. Every
pull request carries a passing test run; without one, none is opened.

Only the scan and the publisher hold a repository token, and they run no
target code: the sandboxes, which do, hold none. The model's key is the patch
job's, where the model works, and the review's. The tests run the patch's
code in a sandbox with no credential at all, and nothing with a credential
runs where they ran: the review starts a fresh sandbox, taking only the
tests' results as data, and it and the
publisher run only when the tests' job succeeded.

Usage: watch.py scan | record
       watch.py patch|verify|review|publish TARGET
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from functools import cmp_to_key
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "agent"), str(HERE.parent / "review")]
import ecosystems  # noqa: E402
import post  # noqa: E402
import propose  # noqa: E402

# What the caller says of itself (update-watch.yml's inputs).
KIND = os.environ["WATCH_KIND"]
if KIND not in ("app", "mirrors"):
    raise ValueError(f"a target is an app or mirrors, not {KIND!r}")
# Trees an application's build reads beside its own: {path, tree, ref}, the
# path relative to the checkout (../../brokk-rs), the file in it naming the
# tree's Git tree id, and the ref of the target's repository holding it,
# `{tree}` standing for that id.
INPUTS = json.loads(os.environ["WATCH_TREES"])
INPUT_PATH = re.compile(r"(?:\.\./)+[A-Za-z0-9][\w.-]*(?:/[A-Za-z0-9][\w.-]*)*")
INPUT_REF = re.compile(r"refs/tags/[A-Za-z0-9][\w.{}-]*")

# What each job hands on, as an artifact: the scan's tickets and snapshots,
# the patch job's patch, the tests' results of it, the review's description.
SCAN, PROPOSAL, TESTED, REVIEWED = Path("scan"), Path("proposal"), Path("tested"), Path("reviewed")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
IDENTITY = ("Update watch", "update-watch@noreply.invalid")
# The checks whose findings are failed tests, not advisories.
TESTS = ("tests", "release-tests")
MAVEN = ecosystems.ECOSYSTEMS["Maven"]
CARGO = ecosystems.ECOSYSTEMS["crates.io"]
# The packages of an application's Cargo workspace that its tests leave out.
CARGO.untested = json.loads(os.environ["WATCH_UNTESTED"])
if KIND != "app" and (INPUTS or CARGO.untested):
    raise ValueError("only an application builds against trees, or leaves packages untested")


def syncing():
    """The mirror sync's own code, from its checkout: a mirror's delivery is
    its patch series."""
    if str(Path.cwd()) not in sys.path:
        sys.path.insert(0, str(Path.cwd()))
    import sync
    return sync


def report(text):
    print(text, flush=True)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(text, file=out)


def output(**values):
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        for name, value in values.items():
            print(f"{name}={value}", file=out)


def git(*args, env=None, capture=False):
    return subprocess.run(["git", *args], check=True, env=env, text=True, capture_output=capture)


def head(repo, ref="HEAD"):
    return git("-C", repo, "rev-parse", ref, capture=True).stdout.strip()


def build_env():
    """A build's environment: no model, repository or runner credential."""
    return {key: value for key, value in os.environ.items() if
            key in ("HOME", "PATH", "JAVA_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR") or key.lower().endswith("_proxy")}


def osv(path, body=None):
    sent = Request("https://api.osv.dev/v1/" + path, headers={"Content-Type": "application/json"},
                   data=json.dumps(body).encode() if body is not None else None)
    with urlopen(sent, timeout=60) as reply:
        return json.load(reply)


def roundup(value):
    """CVSS 3.1's Roundup: the least one-decimal number not below `value`."""
    whole = round(value * 100000)
    return whole / 100000 if whole % 10000 == 0 else (whole // 10000 + 1) / 10


def cvss3(vector):
    """A CVSS 3.x base score from its vector, as FIRST's specification computes it."""
    m = dict(part.split(":", 1) for part in vector.split("/")[1:])
    changed = m["S"] == "C"
    weight = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]] * {"L": 0.77, "H": 0.44}[m["AC"]] * \
        {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]] * \
        {"N": 0.85, "R": 0.62}[m["UI"]]
    iss = 1 - (1 - {"H": 0.56, "L": 0.22, "N": 0}[m["C"]]) * (1 - {"H": 0.56, "L": 0.22, "N": 0}[m["I"]]) * \
        (1 - {"H": 0.56, "L": 0.22, "N": 0}[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    return roundup(min((1.08 if changed else 1) * (impact + 8.22 * weight), 10))


def severity(record):
    """An advisory's severity in words: the database's own rating, or its CVSS
    3.x score's; `unrated` where it gives neither."""
    named = record.get("database_specific", {}).get("severity")
    if named:
        return named.title()
    for rating in record.get("severity", []):
        if rating.get("type") == "CVSS_V3" and rating.get("score", "").startswith("CVSS:3"):
            score = cvss3(rating["score"])
            word = next(w for floor, w in ((9, "Critical"), (7, "High"), (4, "Medium"), (0.1, "Low"), (0, "None"))
                        if score >= floor)
            return f"{word} ({score})"
    return "unrated"


def advisories(coordinates):
    """Each (ecosystem, package, version) with each OSV advisory on it. Querybatch
    returns IDs; each full record gives the package's affected ranges."""
    records = {}
    for offset in range(0, len(coordinates), 1000):
        batch = coordinates[offset:offset + 1000]
        queries = [{"package": {"ecosystem": eco, "name": name}, "version": version} for eco, name, version in batch]
        rows = osv("querybatch", {"queries": queries})["results"]
        if len(rows) != len(batch):
            raise ValueError("OSV answered a different number of queries")
        for coordinate, row, query in zip(batch, rows, queries):
            while True:
                for match in row.get("vulns", []):
                    key = match["id"]
                    if key not in records:
                        records[key] = osv("vulns/" + quote(key, safe=""))
                    if not records[key].get("withdrawn"):
                        yield coordinate, records[key]
                if not row.get("next_page_token"):
                    break
                row = osv("query", {**query, "page_token": row["next_page_token"]})


def affected(eco, package, version, records):
    """Whether OSV says `version` still has any of these advisories."""
    found = osv("query", {"package": {"ecosystem": eco.osv, "name": package}, "version": version})
    return bool({v["id"] for v in found.get("vulns", [])} & {r["id"] for r in records})


def fixed_version(eco, record, package, version):
    """The least release OSV names as fixing `record` beyond `version`, or None."""
    fixes = set()
    for item in record["affected"]:
        named = item["package"]
        if named.get("ecosystem") == eco.osv and (named.get("name") == package or
                                                  eco.osv == "PyPI" and eco.name(named.get("name", "")) == package):
            for interval in item.get("ranges", []):
                if interval["type"] in ("ECOSYSTEM", "SEMVER"):
                    fixes.update(e["fixed"] for e in interval["events"] if "fixed" in e)
    for candidate in sorted(fixes, key=cmp_to_key(eco.compare)):
        # Another affected range for the same package can cover this boundary.
        if eco.compare(version, candidate) < 0 and not affected(eco, package, candidate, [record]):
            return candidate
    return None


def wanted(eco, package, installed, records, latest):
    """The version to move to, or None. An application (`latest`) takes the
    newest release; a mirror, or an application's newest release that is still
    affected, the least release fixing every advisory. Where OSV names no fix,
    the newest release does if OSV says it is clear."""
    if not records:
        return eco.newest(package, installed) if latest else None
    fixes = [fixed_version(eco, r, package, installed) for r in records]
    candidate = eco.newest(package, installed) if latest else None
    if candidate and not affected(eco, package, candidate, records):
        return candidate
    if all(fixes):
        return max(fixes, key=cmp_to_key(eco.compare))
    candidate = candidate or eco.newest(package, installed)
    return candidate if candidate and not affected(eco, package, candidate, records) else None


def failed_checks():
    """What the target's own checks found (the caller's `findings`; without them, nothing): failed tests and advisories a Maven release fixes, which a
    patch may repair, and the rest, which no patch here can (a base image's
    packages). A credential found anywhere stops it: no tree goes to a model."""
    repairs, unfixable = {}, {}
    for check, facts in sorted(json.loads(os.environ.get("FINDINGS") or "{}").items()):
        for fact in facts:
            if isinstance(fact, str) and fact.startswith("Secret finding:"):
                return {"repairs": [], "unfixable": [], "credential": True}
            if check in TESTS:
                repairs.setdefault(("test", fact), {"check": check, "test": fact})
                continue
            # [id, package, installed, fixed], or [id, package, fixed] from a candidate image.
            advisory, package, fixed = fact[0], fact[1], fact[-1] or ""
            item = {"check": check, "id": advisory, "package": package,
                    "installed": fact[2] if len(fact) == 4 else "", "fixed": fixed}
            (repairs if ":" in package and fixed else unfixable).setdefault((advisory, package), item)
    return {"repairs": list(repairs.values()), "unfixable": list(unfixable.values()), "credential": False}


def fingerprint(plan, repairs):
    """The plan's identity: the same coordinates, versions and repairs, the same plan."""
    data = {"plan": [[i["ecosystem"], i["package"], i["installed"], i["version"]] for i in plan],
            "repairs": sorted(json.dumps(r, sort_keys=True) for r in repairs)}
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]


def ids(ticket):
    return sorted({a["id"] for item in ticket["plan"] for a in item["advisories"]} |
                  {r["id"] for r in ticket["repairs"] if "id" in r})


def title(ticket):
    fixes = ids(ticket)
    packages = sorted({i["package"] for i in ticket["plan"]} | {r["package"] for r in ticket["repairs"] if "id" in r})
    if fixes:
        text = f"Fix {', '.join(fixes)} in {', '.join(packages)}"
    elif packages:
        text = f"Update {', '.join(packages)}"
    else:
        text = "Repair the failed tests"
    if packages and any("test" in r for r in ticket["repairs"]):
        text += " and repair the failed tests"
    return text if len(text) <= 200 else text[:197] + "..."


def stem(ticket):
    """The patch's name in a mirror's series, after its number."""
    fixes = ids(ticket)
    if len(fixes) == 1:
        return "fix-" + fixes[0]
    return (f"fix-{len(fixes)}-advisories-" if fixes else "update-") + ticket["fingerprint"][:12]


def targets(token):
    """Each target with its tree: this repository, or each watched mirror's
    maintained branch, cloned with the read token in git's environment."""
    if KIND == "app":
        yield {"name": os.environ["GITHUB_REPOSITORY"].split("/")[1], "kind": "app",
               "branch": os.environ["GITHUB_REF_NAME"]}, Path.cwd()
        return
    sync = syncing()
    auth = sync.host_env("Bearer " + token)
    for slug, spec in sync.projects().items():
        if "watch" not in spec:
            continue
        branch = sync.watched_branch(spec["watch"]["branch"])
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            depth = len(spec.get("patches", [])) + 1
            sync.retried("reading maintained branch", "clone", "-q", f"--depth={depth}", "--single-branch", "-b",
                         branch, os.environ["MIRROR_GIT"] + "/" + slug + ".git", repo, env=auth)
            yield {"name": slug, "kind": "mirror", "branch": branch, "spec": spec}, repo


def current_queue(repo, slug, spec, sha):
    """Only propose against the queue revision actually present on the mirror."""
    sync = syncing()
    patches, _ = sync.queue(slug, spec)
    if not patches:
        return not git("-C", repo, "log", "-1", "--format=%(trailers:key=Mirror-Patch,valueonly)",
                       capture=True).stdout.strip()
    base = sync.head(repo, f"HEAD~{len(patches)}")
    if not base:
        return False
    try:
        return sync.apply(str(repo), base, patches, str(repo) + ".queue") == sha
    except sync.Conflict:
        return False


def snapshot(repo, target, token):
    # A self-contained bundle of this exact tree without its history or
    # checkout credentials, and of each tree it declares as an input. Its
    # source commit is recorded in the ticket.
    name, email = IDENTITY
    who = ("-c", f"user.name={name}", "-c", f"user.email={email}")
    tip = git("-C", repo, *who, "commit-tree", "HEAD^{tree}", "-m", "Scanned tree", capture=True).stdout.strip()
    git("-C", repo, "update-ref", "refs/heads/watch-snapshot", tip)
    refs = ["refs/heads/watch-snapshot"]
    # The read token in git's environment, never its arguments or remote.
    auth = {key: value for key, value in os.environ.items() if not key.startswith("GIT_CONFIG")}
    auth.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                GIT_CONFIG_VALUE_0=propose.git_header(token))
    for number, spec in enumerate(INPUTS):
        tree = (Path(repo) / spec["tree"]).read_text().strip()
        ref = spec["ref"].replace("{tree}", tree)
        if not re.fullmatch(r"[0-9a-f]{40}", tree) or not INPUT_REF.fullmatch(ref):
            raise ValueError(f"input {spec['path']}: {spec['tree']} must name a Git tree and its ref a tag")
        git("-C", repo, "fetch", "-q", "--no-tags", "--depth=1", "origin", ref, env=auth)
        if head(repo, "FETCH_HEAD^{tree}") != tree:
            raise ValueError(f"input {spec['path']}: {ref} is not tree {tree}")
        commit = git("-C", repo, *who, "commit-tree", tree, "-m", f"Input {spec['path']}", capture=True).stdout.strip()
        git("-C", repo, "update-ref", f"refs/heads/watch-input-{number}", commit)
        refs.append(f"refs/heads/watch-input-{number}")
    git("-C", repo, "bundle", "create", target.resolve(), *refs)


def unsupported(repo):
    """What the scan says of a tree with no manifest it reads."""
    known = ", ".join(m for eco in ecosystems.ECOSYSTEMS.values() for m in eco.manifests)
    others = sorted({kind for name, kind in ecosystems.UNWATCHED.items() if (Path(repo) / name).is_file()})
    text = f"No manifest the watch reads ({known}): nothing here is watched."
    if others:
        text += f" It uses {', '.join(others)}, which the watch does not read."
    return text


def read_token():
    """What the scan reads the repository host with: a mirror sync's read
    token, for the mirrors it watches, or an application's own checkout token,
    for itself, which on GitHub is a read token too. github.token is the job's
    token for Brokkr's API, which Bitbucket refuses, and grants nothing on
    GitHub."""
    if KIND == "app" and not propose.on_github():
        return post.checkout_token(os.environ)
    return os.environ["WATCH_READ_TOKEN"]


def scan():
    SCAN.mkdir()
    token = read_token()
    checks = failed_checks()
    rows, results, rules, tickets, pulls, statuses, repaired = [], [], {}, [], {}, {}, set()
    for target, repo in targets(token):
        name, kind = target["name"], target["kind"]
        if not NAME.fullmatch(name):
            raise ValueError(f"invalid target name {name!r}")
        sha = head(repo)
        CARGO.check_untested(repo)
        used = ecosystems.detected(repo)
        if not used:
            rows.append(f"## {name} at `{sha}`\n\n{unsupported(repo)}")
            statuses[name] = "unsupported"
            continue
        deps = {}
        for eco in used:
            found, unresolved = eco.dependencies(repo)
            rows.append(f"## {name} ({eco.osv}) at `{sha}`\n\n"
                        f"Checked {len(found)} pinned {eco.osv} coordinates on `{target['branch']}`.")
            rows.extend("Unresolved declaration: " + item for item in unresolved)
            deps.update({(eco.osv, package, version): paths for (package, version), paths in found.items()})
        if not deps:
            raise ValueError(f"{name} has no resolved coordinates")
        found = {}
        advised = sorted(key for key in deps if ecosystems.ECOSYSTEMS[key[0]].advised)
        for (eco_name, package, installed), record in advisories(advised):
            key = next((a for a in record.get("aliases", []) if a.startswith("CVE-")), record["id"])
            if not re.fullmatch(r"[A-Za-z0-9-]+", key):
                raise ValueError(f"invalid advisory ID {key!r}")
            link = "https://osv.dev/vulnerability/" + quote(record["id"], safe="")
            summary = record.get("summary") or record.get("details", "").split("\n")[0] or key
            rated = severity(record)
            found.setdefault((eco_name, package, installed), {})[key] = (record, {
                "id": key, "link": link, "summary": summary, "published": record["published"], "severity": rated})
            rules[key] = {"id": key, "helpUri": link, "shortDescription": {"text": summary}}
            level = {"Critical": "error", "High": "error", "Low": "note"}.get(rated.split(" ")[0], "warning")
            paths = deps[eco_name, package, installed]
            where = "mirrors.json" if kind == "mirror" else paths[0]
            results.append({"ruleId": key, "level": level, "message": {"text": (
                f"{name} ({', '.join(sorted(set(paths)))}): {package} {installed} — {summary}.")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": where}}}]})
        plan, unfixed = [], False
        for (eco_name, package, installed), paths in sorted(deps.items()):
            eco = ecosystems.ECOSYSTEMS[eco_name]
            known = found.get((eco_name, package, installed), {})
            latest = kind == "app" and eco.takes_newest(repo, package, installed)
            version = wanted(eco, package, installed, [r for r, _ in known.values()], latest)
            listed = [a for _, a in sorted(known.values(), key=lambda pair: pair[1]["id"])]
            unfixed |= bool(listed) and not version
            for advisory in listed:
                rows.append(f"- [{advisory['id']}]({advisory['link']}) · {advisory['severity']} · "
                            f"{advisory['published'][:10]} · {package} · {installed} → {version or 'no release fixes it'}")
            if version:
                plan.append({"ecosystem": eco_name, "package": package, "installed": installed, "version": version,
                             "paths": sorted(set(paths)), "advisories": listed})
                if not listed:
                    rows.append(f"- {package} · {installed} → {version} · {eco.newer}")
        own = checks if kind == "app" else {"repairs": [], "unfixable": [], "credential": False}
        for item in own["unfixable"]:
            rows.append(f"- {item['check']}: {item['id']} in {item['package']} · no release of this project fixes it")
        if own["credential"]:
            rows.append("A check found a credential: no tree goes to a model. The owners resolve it.")
            statuses[name] = "credential"
            continue
        repairs = own["repairs"]
        rows.extend(f"- {r['check']}: {r.get('test') or r['id'] + ' in ' + r['package']} · to repair" for r in repairs)
        if not plan and not repairs:
            statuses[name] = "needs_review" if unfixed or own["unfixable"] else "current"
            if statuses[name] == "current":
                rows.append(f"**Everything is current**: no advisory affects {name}, and nothing it declares has "
                            f"a newer release to take.")
            continue
        ticket = {"name": name, "kind": kind, "branch": target["branch"], "sha": sha, "plan": plan,
                  "repairs": repairs, "ecosystems": [eco.osv for eco in used],
                  "release": MAVEN.release(repo) if kind == "app" and MAVEN in used else None,
                  "fingerprint": fingerprint(plan, repairs)}
        ticket["title"] = title(ticket)
        opened = propose.pull_from("updates/" + name)
        if opened:
            pulls[name] = opened["number"]
        if opened and f"`{ticket['fingerprint']}`" in (opened.get("body") or ""):
            reason, statuses[name] = f"open pull request #{opened['number']} proposes this plan", "proposed"
        elif kind == "mirror" and not current_queue(repo, name, target["spec"], sha):
            reason, statuses[name] = "waiting for the current queue to sync", "needs_review"
        else:
            reason, statuses[name] = "patch requested", "proposed"
            tickets.append(name)
            (SCAN / (name + ".json")).write_text(json.dumps(ticket))
            snapshot(repo, SCAN / (name + ".bundle"), token)
        if statuses[name] == "proposed":
            repaired.update(r["check"] for r in repairs)
        rows.append(f"**{ticket['title']}** (plan `{ticket['fingerprint']}`): {reason}.")
    report("\n\n".join(rows))
    Path("findings.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "OSV", "rules": list(rules.values())}}, "results": results}]}))
    output(tickets=json.dumps(tickets), pulls=json.dumps(pulls), checks=json.dumps(sorted(repaired)),
           status=next(iter(statuses.values())) if KIND == "app" else "")


def used(ticket):
    return [ecosystems.ECOSYSTEMS[name] for name in ticket["ecosystems"]]


def workdir():
    """Where the sandboxes check the target out: deep enough under
    RUNNER_TEMP/target for each input to sit where its path says, inside it."""
    for spec in INPUTS:
        if not INPUT_PATH.fullmatch(spec["path"]):
            raise ValueError(f"an input's path climbs out of the checkout and names a directory: {spec['path']}")
    depth = max((spec["path"].count("../") for spec in INPUTS), default=0)
    return Path(os.environ["RUNNER_TEMP"]).joinpath("target", *["tree"] * depth)


def checkout(ticket):
    root, work = Path(os.environ["RUNNER_TEMP"]) / "target", workdir()
    if root.exists():
        shutil.rmtree(root)
    bundle = SCAN / (ticket["name"] + ".bundle")
    git("clone", "-q", "-b", "watch-snapshot", bundle, work)
    for number, spec in enumerate(INPUTS):
        place = Path(os.path.normpath(work / spec["path"]))
        place.mkdir(parents=True)
        git("-C", work, "fetch", "-q", bundle.resolve(), f"refs/heads/watch-input-{number}")
        archive = subprocess.run(["git", "-C", work, "archive", "FETCH_HEAD"], check=True, capture_output=True).stdout
        subprocess.run(["tar", "-x", "-C", place], input=archive, check=True)
    return work


def make_patch(ticket):
    """The plan applied: each ecosystem makes what it can itself (a lockfile
    move, a toolchain pin), and the AI provider the rest, with every repair."""
    work = checkout(ticket)
    PROPOSAL.mkdir()
    log, left = [], []
    for eco in used(ticket):
        left += eco.apply(work, [i for i in ticket["plan"] if i["ecosystem"] == eco.osv], build_env(), log)
    made = [i for i in ticket["plan"] if i not in left]
    with (PROPOSAL / "changes.md").open("w") as summary:
        if made:
            summary.write("Made without a model:\n\n" + "\n".join(
                f"- `{i['package']}` {i['installed']} → {i['version']}" for i in made) + "\n\n")
        if left or ticket["repairs"]:
            tests = " and ".join(f"`{eco.test_command}`" for eco in used(ticket) if eco.test_command)
            prompt = (f"Apply this update plan to the checkout, then run the project's tests ({tests}) until they "
                      "pass:\n" + json.dumps({"plan": left, "failed_checks": ticket["repairs"]}))
            pairs = [pair for eco in used(ticket) for pair in eco.agent_env()]
            summary.flush()
            subprocess.run(["sh", HERE.parent / "agent/opencode.sh", HERE / "maintainer.json", *pairs, "--",
                            prompt, "--pure", "--agent", "maintainer"], cwd=work, stdout=summary, check=True)
    if ticket["release"]:
        MAVEN.bump(work, ticket["release"], build_env())
    name, email = IDENTITY
    git("-C", work, "add", "-A")
    git("-C", work, "-c", f"user.name={name}", "-c", f"user.email={email}", "commit", "-qm", ticket["title"])
    with (PROPOSAL / "fix.patch").open("wb") as out:
        subprocess.run(["git", "-C", work, "format-patch", "--no-signature", "-1", "--stdout"], stdout=out, check=True)


def changes(before, after, ticket, reached):
    """Every coordinate the patch moved, checked against the plan: each planned
    move made exactly, and nothing else changed but what a failed check names,
    which a repair may move. An ecosystem whose resolver moves what a planned
    package needs (`resolves`: `cargo update --precise` moves serde_core and
    serde_derive with serde, which pins them) may also move a package the plan
    does not name up within its compatible range, or add one, where a planned
    package reaches it in the patched lockfile (`reached`), and drop one
    nothing needs; never move one down, or to another compatible range.

    Returns each move, {ecosystem, package, from, to, why}, from or to None
    where a package is added or dropped; raises ValueError naming the first
    change the plan does not account for."""
    free = {r["package"] for r in ticket["repairs"] if "package" in r}

    def kept(deps):
        return {key: set(paths) for key, paths in deps.items() if key[1] not in free}

    def versions(side, eco, name):
        return {key: paths for key, paths in side.items() if key[:2] == (eco, name)}

    def move(eco, name, old, new, why):
        return {"ecosystem": eco, "package": name, "from": old, "to": new, "why": why}
    expected, actual = kept(before), kept(after)
    planned, moves = set(), []
    for item in ticket["plan"]:
        if item["package"] not in free:
            moved = expected.pop((item["ecosystem"], item["package"], item["installed"]))
            expected.setdefault((item["ecosystem"], item["package"], item["version"]), set()).update(moved)
            planned.add((item["ecosystem"], item["package"]))
            moves.append(move(item["ecosystem"], item["package"], item["installed"], item["version"], "planned"))
    for eco, name in sorted(planned):
        want, got = versions(expected, eco, name), versions(actual, eco, name)
        if want != got:
            raise ValueError(f"{eco} {name}: the plan locks {', '.join(sorted(k[2] for k in want))}, "
                             f"the patch {', '.join(sorted(k[2] for k in got)) or 'none'}")
    for eco in used(ticket):
        if not eco.resolves:
            continue
        names = {key[1] for key in [*expected, *actual] if key[0] == eco.osv} - {n for e, n in planned if e == eco.osv}
        for name in sorted(names):
            was = {eco.compatibility(key[2]): key for key in versions(expected, eco.osv, name)}
            now = {eco.compatibility(key[2]): key for key in versions(actual, eco.osv, name)}
            dropped, added = was.keys() - now.keys(), now.keys() - was.keys()
            if dropped and added:
                raise ValueError(f"{name} moved from {', '.join(sorted(was[b][2] for b in dropped))} to "
                                 f"{', '.join(sorted(now[b][2] for b in added))}, beyond its compatible range")
            for bucket in sorted(was.keys() & now.keys()):
                old, new = was[bucket][2], now[bucket][2]
                if old == new:
                    continue
                if eco.compare(old, new) > 0:
                    raise ValueError(f"{name} moved down, {old} → {new}")
                if (name, new) not in reached[eco.osv]:
                    raise ValueError(f"{name} {old} → {new}: no planned package needs it")
                actual[was[bucket]] = actual.pop(now[bucket])
                moves.append(move(eco.osv, name, old, new, "needed by the plan"))
            for bucket in sorted(added):
                if (name, now[bucket][2]) not in reached[eco.osv]:
                    raise ValueError(f"{name} {now[bucket][2]} was added: no planned package needs it")
                del actual[now[bucket]]
                moves.append(move(eco.osv, name, None, now[bucket][2], "needed by the plan"))
            for bucket in sorted(dropped):
                del expected[was[bucket]]
                moves.append(move(eco.osv, name, was[bucket][2], None, "no longer needed"))
    if actual != expected:
        differ = sorted({" ".join(key) for key in [*expected, *actual] if expected.get(key) != actual.get(key)})
        raise ValueError("the patch must make the planned dependency changes and preserve the others; "
                         "it changes " + ", ".join(differ))
    for eco, name in sorted({key[:2] for key in [*before, *after] if key[1] in free}):
        old, new = ({key[2] for key in side if key[:2] == (eco, name)} for side in (before, after))
        if old != new:
            moves.append(move(eco, name, ", ".join(sorted(old - new)) or None, ", ".join(sorted(new - old)) or None,
                              "repair"))
    return sorted(moves, key=lambda m: (m["ecosystem"], m["package"]))


def coordinates(ticket, work):
    deps, unresolved = {}, []
    for eco in used(ticket):
        found, missing = eco.dependencies(work)
        deps.update({(eco.osv, package, version): paths for (package, version), paths in found.items()})
        unresolved += missing
    return deps, unresolved


def candidate(ticket):
    """The proposal applied to the scanned tree and checked, never executed:
    one commit; only the target's manifests, lock files and sources, as plain
    files; the plan's coordinates moved, and no others but what its resolver
    moved for them (changes). The checkout, the changed paths, and every move."""
    work = checkout(ticket)
    base = head(work)
    name, email = IDENTITY
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_COMMITTER_NAME=name, GIT_COMMITTER_EMAIL=email)
    git("-C", work, "am", "-q", "--3way", str((PROPOSAL / "fix.patch").resolve()), env=env)
    commit = head(work)
    if git("-C", work, "rev-list", "--count", f"{base}..{commit}", capture=True).stdout.strip() != "1":
        raise ValueError("a proposal must contain exactly one commit")
    paths = git("-C", work, "diff", "--no-renames", "--name-only", base, commit, capture=True).stdout.splitlines()
    for path in paths:
        mode = git("-C", work, "ls-tree", commit, "--", path, capture=True).stdout
        # Never the workflows or the watch itself, whatever an ecosystem's sources look like.
        if (not mode.startswith("100644 blob ") or path.startswith(".github/")
                or not any(eco.editable.fullmatch(path) for eco in used(ticket))):
            raise ValueError(f"unexpected path or file mode in the proposed change: {path}")
    git("-C", work, "checkout", "-q", "--detach", base)
    before, unresolved = coordinates(ticket, work)
    git("-C", work, "checkout", "-q", "--detach", commit)
    after, pending = coordinates(ticket, work)
    if unresolved != pending:
        raise ValueError(f"the patch changes the unresolved declarations: {sorted(set(unresolved) ^ set(pending))}")
    reached = {eco.osv: eco.reached(work, [(i["package"], i["version"]) for i in ticket["plan"]
                                           if i["ecosystem"] == eco.osv]) for eco in used(ticket) if eco.resolves}
    return work, paths, changes(before, after, ticket, reached)


def passed(results):
    """The one gate every proposal passes: each build green, tests run, none failing."""
    return (results["exit"] == 0 and results["tests"] > results["skipped"]
            and not results["failures"] and not results["errors"] and not results["failing"])


def described(results):
    text = (f"`{results['command']}` exited {results['exit']}. Tests: {results['tests']}, "
            f"failures: {results['failures']}, errors: {results['errors']}, skipped: {results['skipped']}.")
    if results["failing"]:
        text += " Failing: " + ", ".join(f"`{name}`" for name in results["failing"][:50]) + "."
    return text


def tested(ticket, work):
    """The project's own tests, each ecosystem's, on the patched tree, with
    no model, repository or runner credential: their results together, the
    log, and the JUnit reports they wrote."""
    log, runs = [], []
    # An ecosystem with no tests of its own (the toolchain) is proven by the others'.
    for eco in used(ticket):
        if eco.test_command:
            runs.append({"command": eco.test_command, **eco.test(work, build_env(), log)})
    total = {"command": " && ".join(r["command"] for r in runs), "exit": max(r["exit"] for r in runs),
             "failing": [name for r in runs for name in r["failing"]]}
    total.update({key: sum(r[key] for r in runs) for key in ("tests", "failures", "errors", "skipped")})
    # Each ecosystem must run tests of its own: one green suite proves nothing of another.
    if any(r["tests"] <= r["skipped"] for r in runs):
        total["exit"] = total["exit"] or 1
    return total, "\n".join(log), [Path(report) for r in runs for report in r["reports"]]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify(ticket):
    """The patched source built and tested in a fresh sandbox holding no
    credential, before any pull request. Its results (tested/: what the tests
    found, of the patch with this digest; their log; their JUnit reports) come
    from a workspace the patch's own code ran in, so they are data and no more:
    the review and the publisher take the patch itself from the patch job, and
    run only when this job succeeded (proven)."""
    work, _, _ = candidate(ticket)
    results, log, reports = tested(ticket, work)
    TESTED.mkdir()
    (TESTED / "verification.json").write_text(json.dumps({**results, "patch": digest(PROPOSAL / "fix.patch")}))
    (TESTED / "tests.log").write_text(log)
    for number, path in enumerate(reports):
        (TESTED / "junit").mkdir(exist_ok=True)
        shutil.copyfile(path, TESTED / "junit" / f"{number:03}-{path.name}")
    report(described(results))
    if not passed(results):
        tail = "\n".join(log.splitlines()[-60:])
        report(f"The tests did not pass: no pull request will be opened.\n\n```\n{tail}\n```")
        raise SystemExit("Verification failed. No pull request will be opened.")


def proven(ticket):
    """The tests' results of this very patch, passing; without them, no review
    and no pull request. The workflow adds what these cannot say for
    themselves: the review and the publisher run only when the tests' own job
    succeeded."""
    path = TESTED / "verification.json"
    results = json.loads(path.read_text()) if path.is_file() else None
    if not results or results.get("patch") != digest(PROPOSAL / "fix.patch") or not passed(results):
        raise SystemExit(f"{ticket['name']}: the patch has no passing test run. No pull request is opened.")
    return results


def moved(change):
    """One row of the pull request's list of every package the patch moves."""
    if change["from"] and change["to"]:
        return f"- `{change['package']}` {change['from']} → {change['to']} · {change['why']}"
    if change["to"]:
        return f"- `{change['package']}` added at {change['to']} · {change['why']}"
    return f"- `{change['package']}` {change['from']} removed · {change['why']}"


def review(ticket):
    """The tested patch reviewed by the model in the scanned tree it applies
    to, which it reads and never runs; the pull request's description."""
    verification = proven(ticket)
    work, paths, moves = candidate(ticket)
    REVIEWED.mkdir()
    answer = REVIEWED / "review.json"
    subprocess.run(["sh", HERE.parent / "review/review.sh", (PROPOSAL / "fix.patch").resolve(), answer.resolve()],
                   cwd=work, check=True)
    found = post.answer(answer.read_text())
    if not found or not found["summary"].strip():
        raise ValueError("the reviewer returned no structured review")
    detail = [found["summary"]]
    for comment in found.get("comments", []):
        detail.append(f"- `{comment['path']}:{comment['line']}` ({comment['severity']}) {comment['body']}")
    what = "Mirror" if ticket["kind"] == "mirror" else "Application"
    rows = [f"## {ticket['title']}", f"Update plan `{ticket['fingerprint']}`.",
            f"{what} `{ticket['name']}`, branch `{ticket['branch']}`, commit `{ticket['sha']}`."]
    if ticket["plan"]:
        rows.append("### Plan")
    for item in ticket["plan"]:
        why = "" if item["advisories"] else f" · {ecosystems.ECOSYSTEMS[item['ecosystem']].newer}"
        rows.append(f"`{item['package']}` **{item['installed']} → {item['version']}** in "
                    + ", ".join(f"`{p}`" for p in item["paths"]) + why)
        rows.extend(f"[OSV advisory {a['id']}]({a['link']}) · {a.get('severity', 'unrated')} · "
                    f"published {a['published'][:10]} · {a['summary']}" for a in item["advisories"])
    if ticket["repairs"]:
        rows.append("### Failed checks")
        rows.append("\n".join(f"- {r['check']}: " + (f"`{r['test']}`" if "test" in r else
                              f"{r['id']} in `{r['package']}` {r['installed']}, fixed in {r['fixed']}")
                              for r in ticket["repairs"]))
    if moves:
        rows += ["### Every package it moves", "\n".join(moved(m) for m in moves)]
    made = (PROPOSAL / "changes.md").read_text().strip()
    rows += ["### Change", ", ".join(f"`{p}`" for p in paths), made[:5000],
             "### Tests", described(verification)]
    if CARGO.untested:
        rows.append(f"**Not tested:** {', '.join(f'`{p}`' for p in CARGO.untested)}, which this repository's "
                    "update workflow leaves out.")
    rows += ["### AI review", "\n".join(detail)[:10000]]
    if os.environ.get("RUN_URL"):
        rows.append(f"The watch's run, with its scan and every log: {os.environ['RUN_URL']}")
    body = "\n\n".join(rows)
    (REVIEWED / "body.md").write_text(body + "\n")
    report(body)


def queue_patch(ticket):
    """A mirror's delivery: the patch added to its series in this sync repository."""
    slug = ticket["name"]
    sync = syncing()
    # Reject a stale queue or mirror before proposing. A different project's
    # merged change is safe to include in the new base.
    previous = sync.projects()[slug]
    read = sync.host_env("Bearer " + os.environ["WATCH_READ_TOKEN"])
    git("fetch", "-q", os.environ["MIRROR_GIT"] + "/sync.git", "refs/heads/main", env=read)
    git("checkout", "-q", "--detach", "FETCH_HEAD")
    specs = sync.projects()
    queue = specs[slug].get("patches", [])
    if previous != specs[slug] or git("diff", os.environ["GITHUB_SHA"], "HEAD", "--", f"patches/{slug}",
                                      capture=True).stdout:
        raise ValueError(f"{slug}'s queue changed since the scan. Scan again.")
    latest = git("ls-remote", "--exit-code", os.environ["MIRROR_GIT"] + "/" + slug + ".git",
                 "refs/heads/" + ticket["branch"], env=read, capture=True).stdout
    if latest.split()[0] != ticket["sha"]:
        raise ValueError(f"{slug} moved since the scan. Scan again.")
    number = max((int(p.split("-")[0]) for p in queue if re.match(r"^\d+-", p)), default=0) + 1
    name = f"{number:04}-{stem(ticket)}.patch"
    path = Path("patches") / slug / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((PROPOSAL / "fix.patch").read_bytes())
    specs[slug]["patches"] = [*queue, name]
    Path("mirrors.json").write_text(json.dumps(specs, indent=2) + "\n")
    return ["mirrors.json", str(path)]


def apply_here(ticket):
    """An application's delivery: the patch applied to its own checkout."""
    patch = str(PROPOSAL / "fix.patch")
    paths = [line.split("\t", 2)[2] for line in git("apply", "--numstat", patch, capture=True).stdout.splitlines()]
    git("apply", patch)
    return paths


def publish(ticket):
    """Every delivery, a mirror's or an application's, is a pull request whose
    patch passed its tests: without a passing test run, none is opened."""
    proven(ticket)
    branch = "updates/" + ticket["name"]
    found = propose.pull_from(branch)
    if found and f"`{ticket['fingerprint']}`" in (found.get("body") or ""):
        number = found["number"]
    else:
        # The publisher accepts data from the sandbox, never executes it:
        # the patch is checked against the scan's snapshot before it is staged.
        candidate(ticket)
        paths = (queue_patch if ticket["kind"] == "mirror" else apply_here)(ticket)
        number = propose.submit(branch, ticket["title"], REVIEWED / "body.md", paths, replace=True)
        if number is None:
            raise SystemExit("The reviewed patch changes nothing here.")
    report(f"Pull request #{number}: {ticket['title']}.")
    output(pull=number)


def record():
    """An application's outcome, read from its run. The dependency-check
    artifact's dependency-check.json is what the scan and the publisher found:
    {"status": proposed, current, needs_review (what no release fixes),
    credential (a check found one) or unsupported, "pull": the pull request proposing the update, or null}, for every run whose scan gave
    a status; whether a job failed, the run's own jobs say. The
    same outcome in full, the output `triage`, is for whoever keeps a ledger of
    checks: its pull request also answers those of the caller's `checked` rows
    that it repairs."""
    env = os.environ
    repository = env["GITHUB_REPOSITORY"]
    slug = repository.split("/")[1]
    pull = env.get("PULL") or json.loads(env.get("PULLS") or "{}").get(slug)
    scanned = env.get("STATUS") if env["SCAN_RESULT"] == "success" else None
    if scanned:
        found = {"status": scanned, "pull": int(pull) if pull else None}
        (Path(env["RUNNER_TEMP"]) / "dependency-check.json").write_text(json.dumps(found))
    output(report=json.dumps(bool(scanned)))
    status = scanned or "failed"
    jobs = ("SCAN_RESULT", "PATCH_RESULT", "VERIFY_RESULT", "REVIEW_RESULT", "PUBLISH_RESULT")
    if env["SCAN_RESULT"] != "success" or any(env.get(job) == "failure" for job in jobs) \
            or status == "proposed" and not pull:
        status = "failed"
    outcome = {"status": status}
    if status == "proposed":
        outcome["pull_request"] = propose.pull_page(int(pull))
    attempt = int(env.get("GITHUB_RUN_ATTEMPT") or 1)
    run_url = f"{env['BROKKR_ORIGIN']}/#/{env['WATCH_ORG']}/run/{repository}/{env['GITHUB_RUN_ID']}/attempts/{attempt}"
    receipt = {"run_number": int(env["GITHUB_RUN_NUMBER"]), "attempt": attempt,
               "outcome": outcome, "run_url": run_url}
    reasons = {"proposed": "Dependency update ready for review", "failed": "Update watch failed",
               "needs_review": "Findings need review", "credential": "A check found a credential", "current": "", "unsupported": ""}
    rows = {"dependencies": {"observed": (receipt["run_number"] << 32) + receipt["attempt"],
                             "reason": reasons[status], "run_url": run_url, "dependency_check": receipt,
                             "pull_request": outcome.get("pull_request")}}
    checked = json.loads(env.get("CHECKED") or "{}")
    if outcome.get("pull_request") and checked:
        repaired = set(json.loads(env.get("CHECKS") or "[]"))
        for kind, row in checked[repository.lower()].items():
            if kind in repaired and row["reason"]:
                rows[kind] = {**row, "pull_request": outcome["pull_request"]}
    output(triage=json.dumps({repository.lower(): rows}))


def main():
    command, *names = sys.argv[1:]
    if command in ("scan", "record") and not names:
        return {"scan": scan, "record": record}[command]()
    if len(names) != 1 or not NAME.fullmatch(names[0]):
        raise SystemExit(__doc__)
    ticket = json.loads((SCAN / (names[0] + ".json")).read_text())
    {"patch": make_patch, "verify": verify, "review": review, "publish": publish}[command](ticket)


if __name__ == "__main__":
    main()
