"""Read pinned direct Maven dependencies, and a parent POM from outside the
repository, without loading plugins or running repository code."""
import re
from pathlib import Path
import xml.etree.ElementTree as ET


def expand(text, props):
    seen = set()
    while text not in seen and len(text) < 4096:
        seen.add(text)
        value = re.sub(r"\$\{([^{}]+)\}", lambda m: props.get(m[1], m[0]), text)
        if value == text:
            return text
        text = value
    raise ValueError("cyclic or oversized Maven property")


def dependencies(repo):
    """Read declared reactor modules and local parent POMs. Return coordinates with
    their declaring POMs, a parent from outside the repository among them, and
    dependencies that need external version resolution."""
    repo = Path(repo).resolve()
    models, loading = {}, set()
    found, unresolved, seen, reactor = {}, set(), set(), set()

    def model(path):
        if path in models:
            return models[path]
        if path in loading:
            raise ValueError(f"cyclic Maven parent at {path.relative_to(repo)}")
        loading.add(path)
        root = ET.parse(path).getroot()
        for element in root.iter():
            element.tag = element.tag.rsplit("}", 1)[-1]
        props, managed, external = {}, [], None
        parent = root.find("parent")
        if parent is not None:
            external = parent
            relative = parent.findtext("relativePath", "../pom.xml")
            parent_path = (path.parent / relative).resolve()
            if parent_path.is_dir():
                parent_path = (parent_path / "pom.xml").resolve()
            if relative and parent_path.is_relative_to(repo) and parent_path.is_file():
                _, inherited, versions, _ = model(parent_path)
                if all(inherited["project." + f] == parent.findtext(f) for f in ("groupId", "artifactId", "version")):
                    props.update(inherited)
                    managed.extend(versions)
                    external = None
        for element in root.findall("./properties/*"):
            props[element.tag] = (element.text or "").strip()
        for field in ("version", "groupId", "artifactId"):
            props["project." + field] = expand(root.findtext(field) or root.findtext("parent/" + field, ""), props)
        managed.extend(root.findall("./dependencyManagement/dependencies/dependency"))
        models[path] = root, props, managed, external
        loading.remove(path)
        return models[path]

    def visit(path):
        path = path.resolve()
        relative = str(path.relative_to(repo))
        if path in seen:
            return
        seen.add(path)
        root, props, managed, external = model(path)
        reactor.add((props["project.groupId"] + ":" + props["project.artifactId"], props["project.version"]))

        def value(node, field):
            return expand((node.findtext(field) or "").strip(), props)

        def declare(package, version):
            if not version or re.search(r"[\s${}\[\](),]", package + version) or version in ("LATEST", "RELEASE"):
                unresolved.add(f"{relative} — {package} ({version or 'externally managed'})")
            else:
                found.setdefault((package, version), []).append(relative)

        if external is not None:
            declare(value(external, "groupId") + ":" + value(external, "artifactId"), value(external, "version"))
        versions = {(value(n, "groupId"), value(n, "artifactId")): value(n, "version") for n in managed}
        for node in root.findall("./dependencies/dependency"):
            group, artifact = value(node, "groupId"), value(node, "artifactId")
            declare(group + ":" + artifact, value(node, "version") or versions.get((group, artifact), ""))
        for module in root.findall("./modules/module"):
            child = path.parent / expand(module.text.strip(), props)
            visit(child / "pom.xml" if child.is_dir() else child)

    visit(repo / "pom.xml")
    return {key: paths for key, paths in found.items() if key not in reactor}, sorted(unresolved)
