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
rust-toolchain.toml pins, against Rust's newest stable release.

An ecosystem whose change is mechanical makes it itself (apply): Cargo moves
a lockfile with `cargo update --precise`, Toolchain rewrites the channel. What
it cannot make, a model does: the rest of the plan, and every repair."""
import json
import os
import re
import shutil
import subprocess
import sys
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


def fetched(url):
    """A registry's JSON or XML document, or None when it has no such package."""
    try:
        with urlopen(Request(url, headers={"User-Agent": AGENT}), timeout=60) as reply:
            return reply.read()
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


class Ecosystem:
    osv = ""
    manifests = ()
    editable = re.compile(r"$^")
    test_command = ""
    # Whether OSV keeps advisories for it, and why a release with none is wanted.
    advised = True
    newer = "newer release"
    # Whether its lockfile's resolver moves, adds and drops what a moved package
    # needs. Such an ecosystem says what a package reaches in its lockfile
    # (reached) and which releases its requirements treat as compatible
    # (compatibility), so a patch is checked against what its resolver may do.
    resolves = False

    def detect(self, repo):
        return any((Path(repo) / name).is_file() and not (Path(repo) / name).is_symlink() for name in self.manifests)

    def compare(self, left, right):
        a, b = numbers(left), numbers(right)
        return (a > b) - (a < b)

    def newest(self, package, installed):
        """The newest release after `installed`, or None."""
        found = self.releases(package)
        if not found:
            return None
        best = max(found, key=numbers)
        return best if self.compare(installed, best) < 0 else None

    def release(self, repo):
        """The project's own version, when its update must move it on to publish."""
        return None

    def takes_newest(self, repo, package, installed):
        """Whether an application moves this coordinate to its newest release
        without an advisory: what it declares, not what that pulls in."""
        return True

    def apply(self, work, plan, env, log):
        """Make what of the plan this ecosystem can without a model: the items
        it leaves, for the model."""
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
    SKIP = {".git", "target", "node_modules"}

    def detect(self, repo):
        return super().detect(repo) and (Path(repo) / "Cargo.toml").is_file()

    def files(self, repo):
        repo = Path(repo)
        return sorted(str(p.relative_to(repo)) for p in repo.rglob("rust-toolchain.toml")
                      if p.is_file() and not p.is_symlink() and not self.SKIP & set(p.relative_to(repo).parts))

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

    def apply(self, work, plan, env, log):
        for item in plan:
            for path in item["paths"]:
                file = Path(work) / path
                file.write_text(self.CHANNEL.sub(
                    lambda m: m[1] + item["version"] + m[3] if m[2] == item["installed"] else m[0], file.read_text()))
            log.append(f"rust-toolchain: channel {item['installed']} → {item['version']} in {', '.join(item['paths'])}")
        return []


class Cargo(Ecosystem):
    """A Cargo workspace, read from its Cargo.lock: every crates.io package it
    locks is a coordinate, since RustSec's advisories reach what a dependency
    pulls in. An application moves what its workspace declares to the newest
    release semver allows; anything else moves only to fix an advisory. A
    lockfile move is `cargo update --precise`, made here; a move Cargo.toml's
    requirement does not allow (a major release) is the model's, with the
    source changes it needs. Its tests are the workspace's, on the toolchain
    rust-toolchain.toml pins.

    Only the sandbox image's cargo downloads: a lockfile move, and the fetch
    before the tests. The tests then build offline, so a toolchain rustup
    installs into the job's own home, where any process there could write,
    never needs the network."""
    osv = "crates.io"
    manifests = ("Cargo.toml",)
    editable = re.compile(r"(?:[\w.-]+/)*(?:Cargo\.(?:toml|lock)|[\w.-]+\.rs)")
    resolves = True
    # The workspace's packages its tests leave out (the caller's `untested`).
    untested = ()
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

    @property
    def test_command(self):
        return " ".join(["cargo test --locked --workspace", *self.left_out()])

    def left_out(self):
        return [arg for package in self.untested for arg in ("--exclude", package)]

    def check_untested(self, repo):
        """Refuse an `untested` that is no package of this workspace's own:
        Cargo would only warn, and the pull request would name it all the same."""
        own = {p["name"] for p in self.locked(repo) or [] if not p["source"]}
        for package in self.untested:
            if package not in own:
                raise ValueError(f"untested: {package} is no package of the repository's own in its Cargo.lock")

    @staticmethod
    def locked(repo):
        """Each package Cargo.lock records: name, version, source, dependencies."""
        lock = Path(repo) / "Cargo.lock"
        if not lock.is_file():
            return None
        packages = []
        for block in lock.read_text().split("[[package]]")[1:]:
            field = lambda key: (re.search(rf'^{key} = "([^"]*)"', block, re.M) or [None, ""])[1]  # noqa: E731
            listed = re.search(r"^dependencies = \[(.*?)\]", block, re.M | re.S)
            packages.append({"name": field("name"), "version": field("version"), "source": field("source"),
                             "dependencies": re.findall(r'"([^"]+)"', listed[1]) if listed else []})
        return packages

    def dependencies(self, repo):
        packages = self.locked(repo)
        if packages is None:
            return {}, ["Cargo.toml — no Cargo.lock: nothing is pinned"]
        found, unresolved = {}, []
        for p in packages:
            if p["source"] == self.REGISTRY:
                found.setdefault((p["name"], p["version"]), []).append("Cargo.lock")
            elif p["source"]:
                unresolved.append(f"Cargo.lock — {p['name']} {p['version']} ({p['source'].split('#')[0]}: not crates.io)")
        return found, sorted(unresolved)

    @cache
    def declared(self, repo, lock):
        """The crates.io packages the workspace's own crates depend on directly
        (`lock`, the Cargo.lock read, keys the cache)."""
        packages = self.locked(repo) or []
        versions = {}
        for p in packages:
            if p["source"] == self.REGISTRY:
                versions.setdefault(p["name"], []).append(p["version"])
        direct = set()
        for p in packages:
            if p["source"]:
                continue
            for entry in p["dependencies"]:
                name, *version = entry.split(" ")
                for candidate in versions.get(name, []):
                    if not version or version[0] == candidate:
                        direct.add((name, candidate))
        return frozenset(direct)

    def takes_newest(self, repo, package, installed):
        lock = Path(repo) / "Cargo.lock"
        return (package, installed) in self.declared(str(Path(repo).resolve()), lock.read_text() if lock.is_file() else "")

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

    def reached(self, repo, roots):
        """Every crates.io (name, version) the lockfile's packages `roots`
        depend on, themselves among them, through every dependency it records."""
        packages = self.locked(repo) or []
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

    def newest(self, package, installed):
        """The newest release after `installed` that its requirement admits."""
        found = [v for v in self.releases(package) if self.compatible(installed, v)]
        best = max(found, key=numbers, default=None)
        return best if best and self.compare(installed, best) < 0 else None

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

    def toolchain(self, work, env, log):
        """Where the workspace builds: on the release rust-toolchain.toml pins,
        from the image when it carries it, else installed by rustup into the
        job's own home; on the image's where it pins none. The exit code, and
        the environment."""
        file = Path(work) / "rust-toolchain.toml"
        pinned = Toolchain.CHANNEL.search(file.read_text()) if file.is_file() else None
        if not pinned or not re.fullmatch(r"\d+\.\d+\.\d+", pinned[2]):
            return 0, self.online(env)
        if (self.IMAGE / "toolchains" / f"{pinned[2]}-{self.image().split('-', 1)[1]}").is_dir():
            return 0, {**env, **self.homes(), "RUSTUP_HOME": str(self.IMAGE)}
        own = {**env, **self.homes()}
        return self.run(["rustup", "toolchain", "install"], work, own, log), own

    def apply(self, work, plan, env, log):
        if not plan:
            return plan
        env, left = self.online(env), []
        for item in plan:
            locked = {(p["name"], p["version"]) for p in self.locked(work)}
            if (item["package"], item["version"]) in locked and (item["package"], item["installed"]) not in locked:
                continue
            if self.run(["cargo", "update", "--precise", item["version"], "-p",
                         f"{item['package']}@{item['installed']}"], work, env, log):
                left.append(item)
        return left

    def agent_env(self):
        """The model's Cargo is the image's, which may download what a change needs."""
        return [f"{key}={value}" for key, value in self.online({}).items()]

    def test(self, work, env, log):
        """Everything the lockfile names fetched by the image's cargo, then the
        workspace's tests, offline, on the toolchain it pins, but for the
        packages it leaves out."""
        code = self.run(["cargo", "fetch", "--locked"], work, self.online(env), log)
        if code == 0:
            code, built = self.toolchain(work, env, log)
        if code == 0:
            code = self.run(["cargo", "test", "--locked", "--offline", "--workspace", "--no-fail-fast",
                             *self.left_out()], work, built, log)
        return {"exit": code, **self.results(log[-1]), "reports": []}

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


# The toolchain before Cargo: a patch moves the toolchain first, so Cargo's
# moves and tests run on the new one.
ECOSYSTEMS = {e.osv: e for e in (Maven(), Npm(), PyPI(), Toolchain(), Cargo())}
# Manifests the watch knows of but does not read, named in the scan.
UNWATCHED = {"go.mod": "Go", "Gemfile": "Bundler", "composer.json": "Composer"}


def detected(repo):
    return [e for e in ECOSYSTEMS.values() if e.detect(repo)]
