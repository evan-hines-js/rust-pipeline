"""What the update watch knows of each package ecosystem, one class each:
the manifests that mark a project as its, the coordinates they pin (direct
dependencies, read without running project code), the releases its registry
lists, its version order, the files a patch may touch, and the project's own
test command with how its results are read (test: the exit code, the counts
and failing tests, and the JUnit reports it wrote, if any). Everything else
in the watch is the same for all of them.

Maven resolves through the one Maven repository MAVEN_REPOSITORY names. The
rest read their public registries: npm reads registry.npmjs.org, pip reads pypi.org, and Cargo reads crates.io's index
(index.crates.io) and its downloads (static.crates.io). A Rust project's
toolchain is one more dependency (Toolchain): the release every
rust-toolchain.toml pins, against Rust's newest stable release. So is a Git
submodule (Submodule), against the newest release its repository tags, and a
crate the repository carries with patches of its own (Vendored).

An ecosystem whose change is mechanical makes it itself (apply): Cargo moves
Cargo.toml's requirements and the lockfile, Toolchain rewrites the channel,
Submodule moves the commit, Vendored runs the repository's own script. What it
cannot make, a model does: the rest of the plan, and every repair."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from functools import cache
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen
from xml.sax.saxutils import escape

import manifest



def numbers(version):
    return [int(n) for n in re.findall(r"\d+", version)]


# Registries ask automated clients to say what they are (crates.io's crawler
# policy): a generic name, nothing of who runs it.
AGENT = "brokkr-update-watch/1 (automated dependency check)"


def answered(request):
    """What a public service answers; asked again where the network, or the
    service itself, failed."""
    for wait in (2, 10, None):
        try:
            with urlopen(request, timeout=60) as reply:
                return reply.read()
        except OSError as failed:
            if wait is None or isinstance(failed, HTTPError) and failed.code < 500:
                raise
            time.sleep(wait)


def fetched(url):
    """A registry's JSON or XML document, or None when it has no such package."""
    try:
        return answered(Request(url, headers={"User-Agent": AGENT}))
    except HTTPError as missing:
        if missing.code == 404:
            return None
        raise


def junit(reports):
    """Counts and failing test names from JUnit XML reports (Surefire, Failsafe, pytest)."""
    suites = []
    for path in reports:
        root = ET.parse(path).getroot()
        suites.extend([root] if root.tag == "testsuite" else root.iter("testsuite"))
    counts = {key: sum(int(s.get(key, 0)) for s in suites) for key in ("tests", "failures", "errors", "skipped")}
    failing = [case.get("classname", "") + "." + case.get("name", "") for s in suites for case in s.iter("testcase")
               if case.find("failure") is not None or case.find("error") is not None]
    return {**counts, "failing": failing}


SKIP = {".git", "target", "node_modules"}


def submodules(repo):
    """{path: address} of the repository's Git submodules."""
    file = Path(repo) / ".gitmodules"
    if not file.is_file() or file.is_symlink():
        return {}
    listed = subprocess.run(["git", "config", "-z", "-f", str(file), "--get-regexp", r"^submodule\..*\.(path|url)$"],
                            capture_output=True, text=True).stdout
    fields = dict(row.split("\n", 1) for row in listed.split("\0") if row)
    return {path: fields[key[:-len("path")] + "url"] for key, path in sorted(fields.items()) if key.endswith(".path")}


def own_files(repo, name):
    """Every file `name` of the repository's own: none in a submodule, a build
    folder or behind a link."""
    repo, others = Path(repo), [Path(path).parts for path in submodules(repo)]
    found = []
    for path in repo.rglob(name):
        parts = path.relative_to(repo).parts
        if path.is_file() and not path.is_symlink() and not SKIP & set(parts) \
                and not any(parts[:len(other)] == other for other in others):
            found.append("/".join(parts))
    return sorted(found)


class Ecosystem:
    osv = ""
    manifests = ()
    editable = re.compile(r"$^")
    test_command = ""
    # Whether OSV keeps advisories for it, and why a release with none is wanted.
    advised = True
    newer = "newer release"
    # Whether its lockfile's resolver moves, adds and drops what a moved package
    # needs. Such an ecosystem checks a patch of its own (state, changes)
    # against what its resolver may do.
    resolves = False
    # What the caller keeps below a release, in any ecosystem: {package: {"below": release, "why": reason}}.
    held = {}

    def detect(self, repo):
        return any((Path(repo) / name).is_file() and not (Path(repo) / name).is_symlink() for name in self.manifests)

    def compare(self, left, right):
        a, b = numbers(left), numbers(right)
        return (a > b) - (a < b)

    precedence = staticmethod(numbers)

    def compatible(self, left, right):
        """Whether `right` promises to break nothing that uses `left`, where the ecosystem's versions say."""
        return True

    def free(self, package, version):
        """Whether the caller does not hold the package below this release."""
        return package not in self.held or self.compare(version, self.held[package]["below"]) < 0

    def newest(self, package, installed, compatible=False, free=True):
        """The newest release after `installed`, or None: one that breaks
        nothing (`compatible`), and that the caller does not hold back (`free`)."""
        found = [v for v in self.releases(package) or []
                 if (not free or self.free(package, v)) and (not compatible or self.compatible(installed, v))]
        best = max(found, key=self.precedence, default=None)
        return best if best and self.compare(installed, best) < 0 else None

    def release(self, repo):
        """The project's own version, when its update must move it on to publish."""
        return None

    def takes_newest(self, repo, package, installed):
        """Whether an application moves this coordinate to its newest release
        without an advisory: what it declares, not what that pulls in."""
        return True

    def apply(self, work, plan, env, log, refresh=False):
        """Make what of the plan this ecosystem can without a model: the items
        it leaves, for the model. With `refresh`, whatever the lockfile holds
        beside the plan moves to its newest compatible release too."""
        return plan

    def agent_env(self):
        return []

    def run(self, argv, work, env, log):
        """Run one command of the test, its output in the log; its exit code."""
        done = subprocess.run(argv, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log.append(f"$ {' '.join(map(str, argv))}\n{done.stdout}")
        print(log[-1], flush=True)
        return done.returncode


class Maven(Ecosystem):
    osv = "Maven"
    manifests = ("pom.xml",)
    editable = re.compile(r"(?:[\w.-]+/)*(?:pom\.xml|src/(?:main|test)/java/[\w./-]+\.java)")
    test_command = "mvn clean verify"
    PRERELEASE = re.compile(r"(?i)alpha|beta|milestone|snapshot|preview|incubating"
                            r"|(?:^|[.\-_\d])(?:rc|cr|m|ea|b)\d*(?:$|[.\-_])")

    def dependencies(self, repo):
        return manifest.dependencies(repo)

    @cache
    def compare(self, left, right):
        """The installed Maven's own version ordering, including release qualifiers."""
        lib = Path(shutil.which("mvn")).resolve().parents[1] / "lib" / "*"
        result = subprocess.run(["java", "-cp", str(lib), "org.apache.maven.artifact.versioning.ComparableVersion",
                                 left, right], capture_output=True, text=True, check=True)
        for line in result.stdout.splitlines():
            for sign, order in (("<", -1), ("==", 0), (">", 1)):
                if line.strip() == f"{left} {sign} {right}":
                    return order
        raise ValueError(f"Maven could not compare {left!r} and {right!r}")

    def repository(self):
        return os.environ["MAVEN_REPOSITORY"].rstrip("/")

    def settings(self):
        """A settings.xml that sends every artifact through that repository."""
        path = Path(os.environ["RUNNER_TEMP"]) / "watch-maven-settings.xml"
        path.write_text("<settings><mirrors><mirror><id>watch</id><mirrorOf>*</mirrorOf>"
                        f"<url>{escape(self.repository())}</url></mirror></mirrors></settings>\n")
        return path

    @cache
    def releases(self, package):
        group, artifact = package.split(":")
        listed = fetched(f"{self.repository()}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml")
        if listed is None:
            return []
        return [v.text.strip() for v in ET.fromstring(listed).iter("version")
                if v.text and not self.PRERELEASE.search(v.text)]

    def args(self):
        return ["-B", "-s", str(self.settings())]

    def agent_env(self):
        return ["MAVEN_ARGS=" + " ".join(self.args()), "MAVEN_OPTS=-Xmx512m"]

    def release(self, repo):
        root = ET.parse(Path(repo) / "pom.xml").getroot()
        version = next((e.text or "" for e in root if e.tag.rsplit("}", 1)[-1] == "version"), "").strip()
        return version if re.fullmatch(r"\d+\.\d+\.\d+", version) else None

    def bump(self, work, version, env):
        """An application publishes each version once: its update is the next patch version."""
        major, minor, patch = version.split(".")
        subprocess.run(["mvn", *self.args(), "-q", "org.codehaus.mojo:versions-maven-plugin:2.19.1:set",
                        "-DgenerateBackupPoms=false", f"-DnewVersion={major}.{minor}.{int(patch) + 1}"],
                       cwd=work, env=env, check=True)

    def test(self, work, env, log):
        code = self.run(["mvn", *self.args(), "clean", "verify"], work, env, log)
        reports = sorted(p for kind in ("surefire", "failsafe") for p in Path(work).rglob(f"target/{kind}-reports/TEST-*.xml"))
        return {"exit": code, **junit(reports), "reports": reports}


class Npm(Ecosystem):
    osv = "npm"
    manifests = ("package.json",)
    editable = re.compile(r"(?!(?:.*/)?node_modules/)(?:[\w@.-]+/)*(?:package(?:-lock)?\.json|[\w.-]+\.(?:[cm]?js|ts))")
    test_command = "npm ci && npm test"
    EXACT = re.compile(r"=?v?(\d+\.\d+\.\d+)")

    def dependencies(self, repo):
        """package.json's direct dependencies at the versions package-lock.json
        installs, or pinned exactly in package.json when there is no lock."""
        repo = Path(repo)
        declared = json.loads((repo / "package.json").read_text())
        lock = repo / "package-lock.json"
        installed = json.loads(lock.read_text()).get("packages", {}) if lock.is_file() else None
        found, unresolved = {}, []
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, spec in sorted((declared.get(section) or {}).items()):
                if installed is not None:
                    version = (installed.get("node_modules/" + name) or {}).get("version", "")
                else:
                    exact = self.EXACT.fullmatch(spec.strip())
                    version = exact[1] if exact else ""
                if re.fullmatch(r"\d+\.\d+\.\d+", version):
                    found.setdefault((name, version), []).append("package.json")
                else:
                    unresolved.append(f"package.json — {name} ({spec}: no installed release in package-lock.json)")
        return found, sorted(unresolved)

    @cache
    def releases(self, package):
        listed = fetched("https://registry.npmjs.org/" + quote(package, safe="@"))
        if listed is None:
            return []
        return [v for v in json.loads(listed).get("versions", {}) if re.fullmatch(r"\d+\.\d+\.\d+", v)]

    def apply(self, work, plan, env, log, refresh=False):
        """Each package.json's version and the lockfile, by npm, which runs no
        package's scripts for it. A version written exactly stays so."""
        left = []
        for item in plan:
            asked = json.loads((Path(work) / "package.json").read_text())
            now = next((asked[kind][item["package"]] for kind in ("dependencies", "devDependencies", "optionalDependencies")
                        if item["package"] in asked.get(kind, {})), "")
            exact = ["--save-exact"] if re.match(r"\d", now) else []
            if self.run(["npm", "install", "--package-lock-only", "--ignore-scripts", *exact,
                         f"{item['package']}@{item['version']}"], work, env, log):
                left.append(item)
        return left

    def test(self, work, env, log):
        code = self.run(["npm", "ci", "--no-audit", "--no-fund"], work, env, log)
        if code == 0:
            code = self.run(["npm", "test"], work, env, log)
        return {"exit": code, **self.results(log[-1]), "reports": []}

    @staticmethod
    def results(output):
        """What node's test runner (TAP), tap or Jest printed: counts and failing names."""
        counts = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
        tap = {key: int(n) for key, n in re.findall(r"^# (tests|fail|skipped|skip) (\d+)$", output, re.M)}
        jest = re.search(r"^Tests:\s+(.*?)(\d+) total$", output, re.M)
        if tap:
            counts.update(tests=tap.get("tests", 0), failures=tap.get("fail", 0),
                          skipped=tap.get("skipped", tap.get("skip", 0)))
        elif jest:
            parts = dict((kind, int(n)) for n, kind in re.findall(r"(\d+) (failed|skipped|passed)", jest[1]))
            counts.update(tests=int(jest[2]), failures=parts.get("failed", 0), skipped=parts.get("skipped", 0))
        failing = re.findall(r"^\s*not ok \d+ - (.+?)\s*$", output, re.M) + re.findall(r"^\s*● (.+?)\s*$", output, re.M)
        return {**counts, "failing": [name for name in failing if not name.startswith("Test suite failed")]}


class PyPI(Ecosystem):
    osv = "PyPI"
    manifests = ("requirements.txt", "pyproject.toml")
    editable = re.compile(r"(?:[\w.-]+/)*(?:requirements[\w.-]*\.txt|pyproject\.toml|[\w.-]+\.py)")
    PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([0-9][0-9A-Za-z.!+-]*)")
    PRERELEASE = re.compile(r"(?i)(a|b|rc|dev)\d*")

    @staticmethod
    def name(package):
        return re.sub(r"[-_.]+", "-", package).lower()

    def requirements(self, repo):
        """Each declared requirement, and the file declaring it."""
        repo = Path(repo)
        if (repo / "requirements.txt").is_file():
            for line in (repo / "requirements.txt").read_text().splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    yield line, "requirements.txt"
        if (repo / "pyproject.toml").is_file():
            text = (repo / "pyproject.toml").read_text()
            project = re.search(r"^\[project\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
            listed = re.search(r"^dependencies\s*=\s*\[(.*?)\]", project[1], re.M | re.S) if project else None
            for item in re.findall(r"""["']([^"']+)["']""", listed[1] if listed else ""):
                yield item.strip(), "pyproject.toml"

    def dependencies(self, repo):
        found, unresolved = {}, []
        for line, path in self.requirements(repo):
            pin = self.PIN.fullmatch(line.split(";", 1)[0].strip())
            if pin:
                found.setdefault((self.name(pin[1]), pin[2]), []).append(path)
            else:
                unresolved.append(f"{path} — {line} (not pinned with ==)")
        return found, sorted(unresolved)

    def declares(self, repo, package):
        return any(self.name(re.split(r"[\s<>=!~;\[]", line, 1)[0]) == package for line, _ in self.requirements(repo))

    @cache
    def releases(self, package):
        listed = fetched(f"https://pypi.org/pypi/{quote(package)}/json")
        if listed is None:
            return []
        return [version for version, files in json.loads(listed).get("releases", {}).items()
                if files and not all(f.get("yanked") for f in files) and not self.PRERELEASE.search(version)]

    def test(self, work, env, log):
        """The project's tests in a fresh virtual environment: pytest when the
        project declares it, unittest otherwise."""
        work = Path(work)
        venv = work.parent / "venv"
        python = str(venv / "bin" / "python")
        code = self.run([sys.executable, "-m", "venv", str(venv)], work, env, log)
        if code == 0 and (work / "requirements.txt").is_file():
            code = self.run([python, "-m", "pip", "install", "-r", "requirements.txt"], work, env, log)
        if code == 0 and (work / "pyproject.toml").is_file():
            code = self.run([python, "-m", "pip", "install", "."], work, env, log)
        if code:
            return {"exit": code, "tests": 0, "failures": 0, "errors": 0, "skipped": 0, "failing": [], "reports": []}
        if self.declares(work, "pytest"):
            report = work.parent / "pytest.xml"
            code = self.run([python, "-m", "pytest", "--junitxml", str(report)], work, env, log)
            reports = [report] if report.is_file() else []
            return {"exit": code, **junit(reports), "reports": reports}
        code = self.run([python, "-m", "unittest", "discover", "-v"], work, env, log)
        return {"exit": code, **self.unittest(log[-1]), "reports": []}

    @staticmethod
    def unittest(output):
        ran = re.search(r"^Ran (\d+) tests?", output, re.M)
        skipped = re.search(r"skipped=(\d+)", output)
        failures = re.findall(r"^FAIL: (\S+) \(([^)]+)\)", output, re.M)
        errors = re.findall(r"^ERROR: (\S+) \(([^)]+)\)", output, re.M)
        return {"tests": int(ran[1]) if ran else 0, "failures": len(failures), "errors": len(errors),
                "skipped": int(skipped[1]) if skipped else 0,
                # From Python 3.11 the place ends with the test's own name.
                "failing": [where if where.endswith(f".{name}") else f"{where}.{name}"
                            for name, where in failures + errors]}


class Toolchain(Ecosystem):
    """The Rust toolchain a Cargo project pins: the release each
    rust-toolchain.toml's channel names, one coordinate `rust`, which moves to
    Rust's newest stable release. Every file moves together; an image that
    installs the toolchain reads these files (rustup), so no other pin moves
    with them. It has no tests of its own: Cargo's run on the new toolchain."""
    osv = "Rust"
    manifests = ("rust-toolchain.toml",)
    editable = re.compile(r"(?:[\w.-]+/)*rust-toolchain\.toml")
    test_command = None
    advised = False
    newer = "new stable toolchain"
    STABLE = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
    CHANNEL = re.compile(r'^(\s*channel\s*=\s*")([^"]*)(")', re.M)

    def detect(self, repo):
        return super().detect(repo) and (Path(repo) / "Cargo.toml").is_file()

    def files(self, repo):
        return own_files(repo, "rust-toolchain.toml")

    def dependencies(self, repo):
        found, unresolved = {}, []
        for path in self.files(repo):
            channel = self.CHANNEL.search((Path(repo) / path).read_text())
            if channel and re.fullmatch(r"\d+\.\d+\.\d+", channel[2]):
                found.setdefault(("rust", channel[2]), []).append(path)
            else:
                unresolved.append(f"{path} — channel {channel[2] if channel else '(none)'} (not a pinned release)")
        return found, unresolved

    @cache
    def releases(self, package):
        """Rust's current stable release, as rustup reads it."""
        listed = fetched(self.STABLE) if package == "rust" else None
        found = re.search(rb'^\[pkg\.rust\]\s*\nversion = "(\d+\.\d+\.\d+)', listed or b"", re.M)
        return [found[1].decode()] if found else []

    def apply(self, work, plan, env, log, refresh=False):
        for item in plan:
            for path in item["paths"]:
                file = Path(work) / path
                file.write_text(self.CHANNEL.sub(
                    lambda m: m[1] + item["version"] + m[3] if m[2] == item["installed"] else m[0], file.read_text()))
            log.append(f"rust-toolchain: channel {item['installed']} → {item['version']} in {', '.join(item['paths'])}")
        return []


class Cargo(Ecosystem):
    """A repository's Cargo workspaces, each read from its Cargo.lock: every
    crates.io package it locks is a coordinate, since RustSec's advisories
    reach what a dependency pulls in. An application moves what its own crates
    declare to the newest release, a major one too, and all the rest as far as
    its requirements let it; a mirror moves only what fixes an advisory. The
    requirement in Cargo.toml and the lockfile are changed here; code a new
    release breaks is the model's. A crate the repository carries but did not
    write (a submodule's, or one vendored under [patch]) keeps the
    requirements it came with.

    Only the sandbox image's cargo downloads: a lockfile move, and the fetch
    before the tests. The tests then build offline, so a toolchain rustup
    installs into the job's own home, where any process there could write,
    never needs the network."""
    osv = "crates.io"
    manifests = ("Cargo.toml",)
    editable = re.compile(r"(?:[\w.-]+/)*(?:Cargo\.(?:toml|lock)|[\w.-]+\.rs)")
    resolves = True
    # The packages whose tests the caller leaves out, and its Script that
    # writes the files it generates from the code.
    untested = ()
    generated = None
    REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
    INDEX = "https://index.crates.io/"
    # The sandbox image's rustup home (deploy/Dockerfile's guest-tools stage),
    # root-owned and read-only in the sandbox (ci-policy.json), holding the
    # toolchain Brokkr pins. The egress policy lets only its cargo reach
    # crates.io and the Git hosts a lockfile names (review/egress.json's
    # deps-cargo).
    IMAGE = Path("/opt/rust")

    @staticmethod
    def homes():
        """The job's own, in its temporary directory, since a sandbox's /tmp may
        be its memory: Cargo's downloads, and rustup's home for a pinned
        toolchain the image does not carry (rustup reaches static.rust-lang.org
        and nothing else; that toolchain's cargo, nothing at all)."""
        own = Path(os.environ["RUNNER_TEMP"]) / "watch-rust"
        return {"RUSTUP_HOME": str(own / "rustup"), "CARGO_HOME": str(own / "cargo"),
                "GOCACHE": str(own / "go"), "CARGO_TERM_COLOR": "never"}

    test_command = "cargo test --locked --workspace"

    @staticmethod
    def packages(lock):
        """Each package this Cargo.lock records: name, version, source, dependencies."""
        packages = []
        for block in Path(lock).read_text().split("[[package]]")[1:]:
            field = lambda key: (re.search(rf'^{key} = "([^"]*)"', block, re.M) or [None, ""])[1]  # noqa: E731
            listed = re.search(r"^dependencies = \[(.*?)\]", block, re.M | re.S)
            packages.append({"name": field("name"), "version": field("version"), "source": field("source"),
                             "dependencies": re.findall(r'"([^"]+)"', listed[1]) if listed else []})
        return packages

    @staticmethod
    def crates(repo):
        """{crate: its Cargo.toml} twice: of each crate the repository's owners
        write, and of each vendored in place of a release ([patch]). None a
        submodule brings."""
        found, vendored = {}, set()
        for path in own_files(repo, "Cargo.toml"):
            section = ""
            for line in (Path(repo) / path).read_text().splitlines():
                header = re.match(r"\s*\[+([^\]]+)\]", line)
                if header:
                    section = header[1].strip()
                name = re.match(r'\s*name\s*=\s*"([^"]+)"', line)
                if name and section == "package":
                    found[name[1]] = path
                place = re.search(r'\bpath\s*=\s*"([^"]+)"', line)
                if place and section.startswith("patch."):
                    vendored.add(os.path.normpath(Path(path).parent / place[1] / "Cargo.toml"))
        return tuple({name: path for name, path in found.items() if (path in vendored) == carried}
                     for carried in (False, True))

    def written(self, repo):
        return self.crates(repo)[0]

    def check_untested(self, repo):
        """Refuse an `untested` that is no package of the repository's own:
        Cargo would only warn, and the pull request would name it all the same."""
        own = {p["name"] for lock in own_files(repo, "Cargo.lock") for p in self.packages(Path(repo) / lock)
               if not p["source"]} & set(self.written(repo))
        for package in self.untested:
            if package not in own:
                raise ValueError(f"untested: {package} is no package of the repository's own in its Cargo.lock")

    def dependencies(self, repo):
        locks = own_files(repo, "Cargo.lock")
        if not locks:
            return {}, ["Cargo.toml — no Cargo.lock: nothing is pinned"]
        found, unresolved = {}, set()
        for lock in locks:
            for p in self.packages(Path(repo) / lock):
                if p["source"] == self.REGISTRY:
                    found.setdefault((p["name"], p["version"]), []).append(lock)
                elif p["source"]:
                    unresolved.add(f"{lock} — {p['name']} ({p['source'].split('#')[0]}: not crates.io)")
        return found, sorted(unresolved)

    def declared(self, repo, lock):
        """The crates.io (name, version) the repository's own crates depend on
        directly in this Cargo.lock."""
        packages, written = self.packages(Path(repo) / lock), self.written(repo)
        versions = {}
        for p in packages:
            versions.setdefault(p["name"], []).append(p)
        direct = set()
        for p in packages:
            if p["source"] or p["name"] not in written:
                continue
            for entry in p["dependencies"]:
                name, *version = entry.split(" ")
                direct |= {(name, q["version"]) for q in versions.get(name, [])
                           if q["source"] == self.REGISTRY and (not version or version[0] == q["version"])}
        return direct

    def takes_newest(self, repo, package, installed):
        return any((package, installed) in self.declared(repo, lock) for lock in own_files(repo, "Cargo.lock"))

    @staticmethod
    def index(package):
        name = package.lower()
        prefix = {1: "1", 2: "2", 3: "3/" + name[0]}.get(len(name), name[:2] + "/" + name[2:4])
        return f"{prefix}/{name}"

    @cache
    def releases(self, package):
        """Every release the index lists that is not yanked or a prerelease."""
        listed = fetched(self.INDEX + self.index(package))
        if listed is None:
            return []
        entries = [json.loads(line) for line in listed.decode().splitlines() if line.strip()]
        return [e["vers"] for e in entries if not e.get("yanked") and "-" not in e["vers"].split("+")[0]]

    @staticmethod
    def precedence(version):
        """Semver's order: the release's numbers, a prerelease before its
        release, its identifiers numeric before alphanumeric; build metadata ignored."""
        core, _, pre = version.split("+")[0].partition("-")
        ids = [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split(".")] if pre else []
        return numbers(core)[:3], not pre, ids

    def compare(self, left, right):
        a, b = self.precedence(left), self.precedence(right)
        return (a > b) - (a < b)

    @staticmethod
    def compatibility(version):
        """The range Cargo's default requirement (^) keeps a release in: its
        major, or its minor below 1.0, or its patch below 0.1."""
        release = numbers(version.split("+")[0].split("-")[0])[:3]
        return tuple(release[:next((i for i, n in enumerate(release) if n), 2) + 1])

    def compatible(self, left, right):
        """Whether Cargo's default requirement (^) for `left` admits `right`."""
        return self.compatibility(left) == self.compatibility(right)

    def image(self):
        """The toolchain the image carries, as rustup names it (1.98.1-x86_64-unknown-linux-gnu)."""
        home = self.IMAGE / "toolchains"
        found = sorted(p.name for p in home.iterdir()) if home.is_dir() else []
        if len(found) != 1:
            raise ValueError(f"the sandbox image must carry one Rust toolchain in {home}, not {found}")
        return found[0]

    def online(self, env):
        """Cargo as it may reach the network: the image's, whatever the workspace pins."""
        return {**env, **self.homes(), "RUSTUP_HOME": str(self.IMAGE), "RUSTUP_TOOLCHAIN": self.image()}

    def check(self, script, work, env, log):
        """One of the caller's own checks: its script, at the root, with the
        workspace's toolchain and the crates already fetched. Its exit code."""
        code, built = self.toolchain(work, work, env, log)
        return code or self.run(["./" + script], work, {**built, "CARGO_NET_OFFLINE": "true"}, log)

    def generate(self, work, env, log):
        """The files the caller generates from its code, written anew by its
        script, with every lockfile's crates fetched first. Its exit code."""
        for lock in own_files(work, "Cargo.lock"):
            code = self.run(["cargo", "fetch", "--locked"], (Path(work) / lock).parent, self.online(env), log)
            if code:
                return code
        return self.check(self.generated.run, work, env, log)

    def toolchain(self, at, work, env, log):
        """Where the workspace at `at` builds: on the release the nearest
        rust-toolchain.toml pins, as rustup reads it, from the image when it
        carries it, else installed by rustup into the job's own home; on the
        image's where none is pinned. The exit code, and the environment."""
        around = [folder / "rust-toolchain.toml" for folder in (at, *at.parents) if folder.is_relative_to(work)]
        file = next((path for path in around if path.is_file()), None)
        pinned = Toolchain.CHANNEL.search(file.read_text()) if file else None
        if not pinned or not re.fullmatch(r"\d+\.\d+\.\d+", pinned[2]):
            return 0, self.online(env)
        if (self.IMAGE / "toolchains" / f"{pinned[2]}-{self.image().split('-', 1)[1]}").is_dir():
            return 0, {**env, **self.homes(), "RUSTUP_HOME": str(self.IMAGE)}
        own = {**env, **self.homes()}
        return self.run(["rustup", "toolchain", "install"], at, own, log), own

    @staticmethod
    def raised(requirement, installed, version):
        """The requirement that takes `version` where `requirement` takes
        `installed` and not it, as precise as it was; None for one it does not
        write (a range, a wildcard)."""
        found = re.fullmatch(r"\s*([=^~]?)\s*(\d+(?:\.\d+){0,2})(?:[-+][\w.+-]*)?\s*", requirement)
        if not found:
            return None
        parts = found[2].split(".")
        if parts != installed.split("-")[0].split("+")[0].split(".")[:len(parts)] and (
                found[1] in ("=", "~") or Cargo.compatibility(found[2]) != Cargo.compatibility(installed)):
            return None
        kept = len(parts) if found[1] == "~" else max(len(parts), len(Cargo.compatibility(version)))
        return found[1] + ".".join(version.split("+")[0].split(".")[:kept])

    def require(self, work, lock, items):
        """Raise what the repository's own crates require of each package to its
        planned release, in the workspace's Cargo.toml and its crates'."""
        own = {p["name"] for p in self.packages(work / lock) if not p["source"]}
        manifests = {str(Path(lock).parent / "Cargo.toml")} | {
            path for name, path in self.written(work).items() if name in own}
        planned = {}
        for item in items:
            planned.setdefault(item["package"], []).append(item)

        def write(match, package):
            for item in planned.get(package, []):
                new = self.raised(match[2], item["installed"], item["version"])
                if new:
                    return match[1] + new + match[3]
            return match[0]
        for path in sorted(manifests):
            file, section, lines = work / path, "", []
            text = file.read_text()
            for line in text.splitlines(keepends=True):
                header = re.match(r"\s*\[+\s*([^\]]+?)\s*\]", line)
                if header:
                    section = header[1]
                table = re.search(r"dependencies\.[\"']?([\w-]+)[\"']?$", section)
                if table:
                    body = text[text.index("[" + section + "]"):].split("\n[", 1)[0]
                    renamed = re.search(r'^\s*package\s*=\s*"([^"]+)"', body, re.M)
                    line = re.sub(r'^(\s*version\s*=\s*")([^"]*)(")',
                                  lambda m: write(m, renamed[1] if renamed else table[1]), line)
                elif section.endswith("dependencies"):
                    key = re.match(r"\s*[\"']?([\w-]+)[\"']?\s*=\s*", line)
                    renamed = re.search(r'\bpackage\s*=\s*"([^"]+)"', line)
                    if key:
                        line = re.sub(r'^(\s*[\"\']?[\w-]+[\"\']?\s*=\s*(?:\{.*?\bversion\s*=\s*)?")([^"]*)(")',
                                      lambda m: write(m, renamed[1] if renamed else key[1]), line)
                lines.append(line)
            file.write_text("".join(lines))

    def taken(self, item, locked, declared, refresh):
        """What became of a planned move in a lockfile: the release now locked
        for it, "" where the package is locked no more, or None while the move
        is not made. It is made once the old release is no longer what a crate
        of the repository's own takes and the planned one is locked; with
        `refresh`, a later one compatible with it will do. One with an advisory
        is made once nothing below its fix is locked for it, wherever it went."""
        name, old, planned = item["package"], item["installed"], item["version"]
        versions = [v for n, v in locked if n == name]
        if item["advisories"]:
            if any(v == old or self.compatible(old, v) and self.compare(v, planned) < 0 for v in versions):
                return None
            found = [v for v in versions if v == planned or refresh and self.compare(planned, v) <= 0]
            return max(found, key=self.precedence, default=None if versions else "")
        if (name, old) in declared:
            return None
        return max((v for v in versions if v == planned or refresh and self.compatible(planned, v)
                    and self.compare(planned, v) <= 0), key=self.precedence, default=None)

    def missing(self, work, lock, items, refresh):
        """The planned moves this Cargo.lock does not hold yet."""
        locked, declared = {(p["name"], p["version"]) for p in self.packages(work / lock)}, self.declared(work, lock)
        return [i for i in items if self.taken(i, locked, declared, refresh) is None]

    def raise_together(self, work, lock, items, env, log):
        """Require these releases and resolve with them, or leave everything as it was."""
        files = [work / path for path in [lock, *own_files(work, "Cargo.toml")]]
        before = {file: file.read_bytes() for file in files}
        self.require(work, lock, items)
        if self.run(["cargo", "update"], (work / lock).parent, env, log):
            for file, content in before.items():
                file.write_bytes(content)

    def apply(self, work, plan, env, log, refresh=False):
        """For a mirror, each planned package moved alone. For an application
        (`refresh`), the lockfile moved as far as its requirements let it, then
        the requirements that refuse a planned release raised: all at once,
        since crates of one family pin one another, and where that does not
        resolve, each alone, so one that needs its features or code changed
        holds back no other."""
        work, env, left = Path(work), self.online(env), []
        for lock in own_files(work, "Cargo.lock") if plan else []:
            at = (work / lock).parent
            items = self.concerned(plan, lock, self.declared(work, lock), refresh)
            if refresh:
                self.run(["cargo", "update"], at, env, log)
                refused = self.missing(work, lock, items, refresh)
                for group in ([refused], [[item] for item in refused], [None]) if refused else []:
                    for together in group:
                        # At the end, what is left together again: a family of its own.
                        still = [i for i in self.missing(work, lock, items, refresh) if not together or i in together]
                        if still:
                            self.raise_together(work, lock, still, env, log)
            else:
                for item in self.missing(work, lock, items, refresh):
                    self.run(["cargo", "update", "--precise", item["version"], "-p",
                              f"{item['package']}@{item['installed']}"], at, env, log)
            left += [i for i in self.missing(work, lock, items, refresh) if i not in left]
        return left

    @staticmethod
    def concerned(plan, lock, declared, refresh):
        """The plan's items this Cargo.lock must hold. What an application's own
        crates do not declare here, and no advisory names, only follows."""
        return [i for i in plan if lock in i["paths"]
                and (i["advisories"] or not refresh or (i["package"], i["installed"]) in declared)]

    def agent_env(self):
        """The model's Cargo is the image's, which may download what a change needs."""
        return [f"{key}={value}" for key, value in self.online({}).items()]

    def test(self, work, env, log):
        """In each workspace, everything its lockfile names fetched by the
        image's cargo, then its tests, offline, on the toolchain it pins, but
        for the packages left out. One whose every crate is left out is not
        built, whatever crates of another workspace it uses by path."""
        work, written = Path(work), self.written(work)
        total = {"exit": 0, "tests": 0, "failures": 0, "errors": 0, "skipped": 0, "failing": [], "reports": []}
        commands, locks = [], own_files(work, "Cargo.lock")
        folders = {(work / lock).parent for lock in locks}
        for lock in locks:
            at = (work / lock).parent
            own = {p["name"] for p in self.packages(work / lock) if not p["source"]} & set(written)
            left_out = [arg for name in self.untested if name in own for arg in ("--exclude", name)]
            members = {name for name in own if at == next(up for up in (work / written[name]).parents if up in folders | {work})}
            if members and members <= set(self.untested):
                # Its crates all the same, for a check of the caller's that builds it its own way.
                code = self.run(["cargo", "fetch", "--locked"], at, self.online(env), log)
                total["exit"], total["errors"] = total["exit"] or code, total["errors"] + bool(code)
                continue
            place = [] if lock == "Cargo.lock" else ["--manifest-path", str(Path(lock).parent / "Cargo.toml")]
            commands.append(" ".join([self.test_command, *place, *left_out]))
            code = self.run(["cargo", "fetch", "--locked"], at, self.online(env), log)
            if code == 0:
                code, built = self.toolchain(at, work, env, log)
            if code == 0:
                code = self.run(["cargo", "test", "--locked", "--offline", "--workspace", "--no-fail-fast",
                                 *left_out], at, built, log)
            total["exit"] = total["exit"] or code
            found = self.results(log[-1])
            # One that never got as far as a failing test: it did not build, or could not be fetched.
            found["errors"] += bool(code and not found["failures"])
            for key, value in found.items():
                total[key] += value
        return {**total, "command": " && ".join(commands)}

    def state(self, work):
        """What a patch is checked by, read before it and after: each
        Cargo.lock's packages, and what the repository's own crates declare."""
        return {lock: {"packages": self.packages(Path(work) / lock), "declared": self.declared(work, lock)}
                for lock in own_files(work, "Cargo.lock")}

    def reached(self, packages, roots):
        """Every crates.io (name, version) `roots` depend on, themselves among
        them, through every dependency the lockfile records."""
        named = {}
        for p in packages:
            named.setdefault(p["name"], []).append(p)

        def resolved(entry):
            # "name", or "name version" (and its source) where it locks more than one.
            name, *rest = entry.split(" ")
            return [p for p in named.get(name, []) if not rest or p["version"] == rest[0]]
        todo = [p for name, version in roots for p in named.get(name, []) if p["version"] == version]
        seen = set()
        while todo:
            p = todo.pop()
            key = (p["name"], p["version"], p["source"])
            if key not in seen:
                seen.add(key)
                todo.extend(q for entry in p["dependencies"] for q in resolved(entry))
        return {(name, version) for name, version, source in seen if source == self.REGISTRY}

    def changes(self, before, after, plan, refresh):
        """Every move a patch makes, each accounted for or refused (ValueError):
        - a planned package is at its planned release;
        - what the repository's own crates declare changes only as planned (or,
          with `refresh`, up within its compatible range), and a crate they
          newly declare is one a planned package needs;
        - what those pull in moves, or is added, as the resolver chose with
          `refresh`, down too where a newer release pins it; without, only up,
          and only what a planned package needs.
        Returns [(package, from, to, why)], from or to None where one is added
        or dropped; a crate from Git shows its commits."""
        if before.keys() != after.keys():
            raise ValueError(f"the patch adds or removes a lockfile: {sorted(before.keys() ^ after.keys())}")
        moves = set()
        for lock in sorted(before):
            was, now = before[lock], after[lock]
            old, new = ({(p["name"], p["version"]) for p in side["packages"] if p["source"] == self.REGISTRY}
                        for side in (was, now))
            items = self.concerned(plan, lock, was["declared"], refresh)
            target = {}
            for item in items:
                name, installed = item["package"], item["installed"]
                target[name, installed] = version = self.taken(item, new, now["declared"], refresh)
                if version is None:
                    held = sorted(v for n, v in (new if item["advisories"] else now["declared"]) if n == name)
                    raise ValueError(f"{lock}: {name} is planned at {item['version']}, "
                                     f"the patch has {', '.join(held) or 'none'}")
                moves.add((name, installed, version or None, "planned" if version else "no longer needed"))
            reached = {(name, version) for (name, _), version in target.items()}
            needed = self.reached(now["packages"], reached)
            wanted = {}
            for name, version in was["declared"]:
                wanted.setdefault(name, set()).add(target.get((name, version), version))
            for name, version in sorted(now["declared"]):
                if name not in wanted:
                    if (name, version) not in needed:
                        raise ValueError(f"{lock}: {name} is newly declared, and no planned package needs it")
                elif not any(version == v or refresh and self.compatible(v, version) and self.compare(v, version) < 0
                             for v in wanted[name]):
                    raise ValueError(f"{lock}: {name} is declared at {version}, which the plan does not name")
            planned = {i["package"] for i in items}
            for name in sorted({n for n, _ in old ^ new}):
                left = {self.compatibility(v): v for n, v in old - new if n == name}
                came = {self.compatibility(v): v for n, v in new - old if n == name}
                for bucket in sorted(left.keys() & came.keys()):
                    a, b = left.pop(bucket), came.pop(bucket)
                    if (name, a, b, "planned") in moves:
                        continue
                    down = self.compare(a, b) > 0
                    if down and not refresh:
                        raise ValueError(f"{lock}: {name} moved down, {a} → {b}")
                    if (name, b) not in needed and not refresh:
                        raise ValueError(f"{lock}: {name} {a} → {b}: no planned package needs it")
                    moves.add((name, a, b, "down, as a newer release pins it" if down else "needed by the plan"
                               if (name, b) in needed else "newest compatible release"))
                for version in sorted(came.values()):
                    if (name, version) in reached:
                        continue
                    if (name, version) not in needed and not refresh:
                        raise ValueError(f"{lock}: {name} {version} was added: no planned package needs it")
                    moves.add((name, None, version, "needed by the plan" if (name, version) in needed
                               else "needed by a newer release"))
                for version in sorted(left.values()):
                    if not (name in planned and (name, version) in target):
                        moves.add((name, version, None, "no longer needed"))
            git = [{p["name"]: p["source"].partition("#")[2][:9] for p in side["packages"]
                    if p["source"].startswith("git+")} for side in (was, now)]
            for name in sorted(git[0].keys() & git[1].keys()):
                if git[0][name] != git[1][name]:
                    if not refresh:
                        raise ValueError(f"{lock}: {name} moved to another commit, which the plan does not name")
                    moves.add((name, git[0][name], git[1][name], "newest commit of its branch"))
        return sorted(moves, key=lambda move: (move[0], move[1] or "", move[2] or ""))

    @staticmethod
    def results(output):
        """What libtest printed for every test binary and doctest run: counts and failing names."""
        counts = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
        for passed, failed, ignored in re.findall(
                r"^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", output, re.M):
            counts["tests"] += int(passed) + int(failed) + int(ignored)
            counts["failures"] += int(failed)
            counts["skipped"] += int(ignored)
        return {**counts, "failing": re.findall(r"^test (\S+(?: - \S+)*) \.\.\. FAILED$", output, re.M)}


class Submodule(Ecosystem):
    """A Git submodule: the commit it is at, against the newest release its
    repository tags (v1.2.3 or 1.2.3). Only the scan asks that repository; it
    ships both commits' files in the snapshot (watch.py). What the project
    keeps against it, patches, may change with it. It has no tests of its own:
    the project's run with the new files in place."""
    osv = "Git submodule"
    manifests = (".gitmodules",)
    editable = re.compile(r"(?:[\w.-]+/)*[\w.-]+\.patch")
    test_command = None
    advised = False
    TAG = re.compile(r"v?(\d+\.\d+\.\d+)")

    def commits(self, repo):
        """{path: commit} of the submodules, as the index holds them."""
        listed = subprocess.run(["git", "-C", str(repo), "ls-files", "-s", "-z"], check=True, capture_output=True,
                                text=True).stdout
        found = {}
        for row in listed.split("\0"):
            about, _, path = row.partition("\t")
            if about.startswith("160000 "):
                found[path] = about.split(" ")[1]
        return found

    def dependencies(self, repo):
        found, at = {}, self.commits(repo)
        for path, url in submodules(repo).items():
            if path in at:
                found.setdefault((url, at[path]), []).append(path)
        return found, []

    @cache
    def releases(self, package):
        """{release: commit} the repository tags; an annotated tag's own commit."""
        if not package.startswith("https://"):
            raise ValueError(f"a submodule is read over https, not {package}")
        listed = subprocess.run(["git", "ls-remote", "--tags", package], check=True, capture_output=True, text=True).stdout
        found = {}
        for row in listed.splitlines():
            commit, _, ref = row.partition("\t")
            tag = self.TAG.fullmatch(ref[len("refs/tags/"):].replace("^{}", ""))
            if tag and (ref.endswith("^{}") or tag[1] not in found):
                found[tag[1]] = commit
        return found

    def newest(self, package, installed, compatible=False, free=True):
        """The newest release's commit, or None at it, or past it, or at no release."""
        releases = self.releases(package)
        at = max((v for v, commit in releases.items() if commit == installed), key=numbers, default=None)
        best = max((v for v in releases if not free or self.free(package, v)), key=numbers, default=None)
        return releases[best] if best and at and numbers(at) < numbers(best) else None

    def shown(self, package, commit):
        """The release a commit is, for a person to read."""
        return next((v for v, c in self.releases(package).items() if c == commit), commit[:9])

    def apply(self, work, plan, env, log, refresh=False):
        for item in plan:
            for path in item["paths"]:
                subprocess.run(["git", "-C", str(work), "update-index", "--cacheinfo", f"160000,{item['version']},{path}"],
                               check=True)
                log.append(f"submodule: {path} {item['installed']} → {item['version']}")
        return []


class Script:
    """A script of the caller's own and the files and folders it writes, as it
    says of them: {"run": "scripts/generate", "writes": ["deploy/crds"]}."""
    PATH = re.compile(r"(?!\.)[\w.-]+(?:/(?!\.)[\w.-]+)*")

    def __init__(self, what, said):
        if set(said) != {"run", "writes"} or not said["writes"] or not all(
                self.PATH.fullmatch(path) for path in [said["run"], *said["writes"]]):
            raise ValueError(what + ': {"run": a script of the repository, "writes": [the files and folders it writes]}')
        self.run, self.places = said["run"], said["writes"]

    def writes(self, path):
        return any(path == place or path.startswith(place + "/") for place in self.places)


class Vendored(Ecosystem):
    """The crates a repository carries under [patch] with changes of its own,
    each against crates.io's newest release. Only the repository knows how it
    keeps them, so the caller names its script and the folders that writes
    (`vendored`, {"run": "scripts/update-vendor.py", "writes": ["vendor"]});
    without one they stay as they are. The script is called as

        RUN PACKAGE=VERSION...

    with every published crate it may need, the present release and the new
    one, in Cargo's download cache (CARGO_HOME). It moves them, changes and
    all, and exits 0; or names the files it left conflict markers in, exits
    otherwise, and goes on from there when called again without them. It never
    leaves out one of the repository's changes of itself: that is a person's.
    It has no tests of its own: the project's run with the new crates in place."""
    osv = "vendored crate"
    test_command = None
    advised = False

    def __init__(self, cargo):
        self.cargo, self.caller, self.said = cargo, None, ""

    def releases(self, package):
        return self.cargo.releases(package)

    def compare(self, left, right):
        return self.cargo.compare(left, right)

    def compatible(self, left, right):
        return self.cargo.compatible(left, right)

    def precedence(self, version):
        return self.cargo.precedence(version)

    def detect(self, repo):
        return bool(self.caller and self.cargo.crates(repo)[1])

    def dependencies(self, repo):
        found = {}
        for name, path in self.cargo.crates(repo)[1].items():
            package = re.split(r"(?m)^\[(?!package\])", (Path(repo) / path).read_text().partition("[package]")[2])[0]
            version = re.search(r'^version\s*=\s*"([^"]+)"', package, re.M)
            if version:
                found[name, version[1]] = [path]
        return found, []

    def apply(self, work, plan, env, log, refresh=False):
        """The script run for the whole plan, then what the repository's own
        crates require raised to the moved releases, and locked."""
        if not plan:
            return []
        work, env = Path(work), self.cargo.online(env)
        for item in plan:
            for version in (item["installed"], item["version"]):
                self.run(["cargo", "info", "--quiet", "--registry", "crates-io", f"{item['package']}@{version}"],
                         work.parent, env, log)
        self.run([work / self.caller.run, *(f"{i['package']}={i['version']}" for i in plan)], work, env, log)
        self.said = log[-1]
        now = self.dependencies(work)[0]
        made = [i for i in plan if (i["package"], i["version"]) in now]
        for lock in own_files(work, "Cargo.lock") if made else []:
            self.cargo.require(work, lock, made)
            # It may not resolve before the rest of the plan is made; Cargo then does it all.
            self.run(["cargo", "update"], (work / lock).parent, env, log)
        return [i for i in plan if i not in made]


# The toolchain, the submodules and the vendored crates before Cargo: its
# moves and tests are made on the new ones.
CARGO = Cargo()
ECOSYSTEMS = {e.osv: e for e in (Maven(), Npm(), PyPI(), Toolchain(), Submodule(), Vendored(CARGO), CARGO)}
# Manifests the watch knows of but does not read, named in the scan.
UNWATCHED = {"go.mod": "Go", "Gemfile": "Bundler", "composer.json": "Composer"}


def detected(repo):
    return [e for e in ECOSYSTEMS.values() if e.detect(repo)]
