#!/usr/bin/env python3
"""Writes onetdns-bin/third-party-licenses.txt, the notices `OnetDNS licenses` prints.

The notices cover what the release executables contain besides OnetDNS: the crates
`cargo build -p onetdns --release` links for each target of the release workflow, the Rust
standard library, the musl libc the Linux targets link statically, and the React build the
dashboard embeds. Proc-macros and what only build scripts use are not linked.

A crate that offers MIT is listed under MIT, the shortest text. Each license text is printed
once, after the list, so a crate adds only its copyright lines. A license without a rule here,
or a license file without the expected text, stops the script rather than being left out.

usage: third_party_licenses.py [--check]
"""
from __future__ import annotations

import argparse
import difflib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple, NoReturn

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "onetdns-bin" / "third-party-licenses.txt"
DASHBOARD = ROOT / "crates" / "onetdns-control" / "dashboard"
PACKAGE = "onetdns"
RULE = "-" * 79
HEADER = """\
Third-party software in OnetDNS

The OnetDNS release executables contain the software below. Each entry names its license
and the copyright notices it carries, and the license texts follow the list. Some crates are
linked only into the executables of some platforms.

"""


class License(NamedTuple):
    title: str
    # The first words of the terms. The lines of a license file before them are its notices,
    # apart from the title.
    start: str
    titles: tuple[str, ...]


LICENSES = {
    "MIT": License("MIT License", "Permission is hereby granted",
                   ("MIT License", "The MIT License", "The MIT License (MIT)")),
    "BSD-3-Clause": License("BSD 3-Clause License", "Redistribution and use in source and binary forms",
                            ("BSD 3-Clause License",)),
}


class Entry(NamedTuple):
    name: str
    license: str
    notices: list[str]
    # The license terms as the entry's own file wraps them, or empty to use another entry's.
    terms: str = ""


def fail(message: str) -> NoReturn:
    sys.exit(f"third_party_licenses.py: {message}")


def cargo(*args: str) -> str:
    return subprocess.run(["cargo", "--color=never", *args, "--locked"], cwd=ROOT, check=True,
                          stdout=subprocess.PIPE, text=True, encoding="utf-8").stdout


def release_targets() -> list[str]:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    targets = re.findall(r"^\s*target: (\S+)\s*$", workflow, re.M)
    if not targets:
        fail("release.yml names no target")
    return targets


def linked_crates(targets: list[str], members: set[str]) -> dict[tuple[str, str], str]:
    """The crates outside `members` linked for any of `targets`, with their license expressions."""
    crates: dict[tuple[str, str], str] = {}
    for target in targets:
        tree = cargo("tree", "-p", PACKAGE, "--target", target, "-e", "normal,no-proc-macro",
                     "--prefix", "none", "--format", "{p}|{l}")
        for line in tree.splitlines():
            package, expression = line.removesuffix(" (*)").rsplit("|", 1)
            name, version = package.split(" ")[:2]
            if name not in members:
                crates[(name, version.removeprefix("v"))] = expression
    return crates


def choose(crate: str, expression: str) -> str:
    """MIT where offered; otherwise the single license, which must have a rule here."""
    options = [option.strip() for option in expression.replace("/", " OR ").split(" OR ")]
    if "MIT" in options:
        return "MIT"
    if len(options) == 1 and options[0] in LICENSES:
        return options[0]
    fail(f"{crate}: no rule for {expression}")


def license_file(crate: str, directory: Path, license: str, expression: str) -> Path:
    files = [f for f in directory.iterdir() if f.is_file() and re.match(r"(LICEN[CS]E|COPYING)", f.name, re.I)]
    named = [f for f in files if license.split("-")[0] in f.name.upper()]
    if len(named) == 1:
        return named[0]
    if not named and len(files) == 1 and expression == license:
        return files[0]
    fail(f"{crate}: cannot tell which of {sorted(f.name for f in files)} holds {license}")


def split_license(crate: str, text: str, license: str) -> tuple[list[str], str]:
    """The notice lines of a license file and the terms that follow them."""
    rule = LICENSES[license]
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.strip().startswith(rule.start)), None)
    if start is None:
        fail(f"{crate}: its license file does not hold the {license} terms")
    notices = [line.strip() for line in lines[:start] if line.strip() and line.strip() not in rule.titles]
    terms = "\n".join(line.rstrip() for line in lines[start:]).strip()
    return notices, terms


def copyright_file(crate: str, directory: Path) -> list[str]:
    """For a license that names no holder: the first sentence of the crate's COPYRIGHT file."""
    path = directory / "COPYRIGHT"
    if not path.is_file():
        fail(f"{crate}: its license names no copyright holder and it has no COPYRIGHT file")
    text = " ".join(path.read_text(encoding="utf-8").split())
    return [text.split(". ")[0].removesuffix(".") + "."]


def crate_entries(targets: list[str]) -> list[Entry]:
    metadata = json.loads(cargo("metadata", "--format-version", "1"))
    packages = metadata["packages"]
    # The workspace members are OnetDNS itself.
    members = {p["name"] for p in packages if p["id"] in metadata["workspace_members"]}
    directories = {(p["name"], p["version"]): Path(p["manifest_path"]).parent for p in packages}
    entries = []
    for (name, version), expression in linked_crates(targets, members).items():
        crate = f"{name} {version}"
        license = choose(crate, expression)
        directory = directories[(name, version)]
        text = license_file(crate, directory, license, expression).read_text(encoding="utf-8")
        notices, terms = split_license(crate, text, license)
        entries.append(Entry(crate, license, notices or copyright_file(crate, directory), terms))
    return entries


def one(pattern: str, text: str, what: str) -> str:
    found = set(re.findall(pattern, text))
    if len(found) != 1:
        fail(f"expected one {what}, found {sorted(found)}")
    return found.pop()


def runtime_entries(targets: list[str]) -> list[Entry]:
    """What the release executables contain that Cargo.lock does not list."""
    toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
    entries = [Entry(f"Rust standard library {toolchain}", "MIT", [
        "Copyright The Rust Project Developers (see https://thanks.rust-lang.org)",
        f"The notices of the crates it contains are in COPYRIGHT-library.html of Rust {toolchain}.",
    ])]
    if any("-linux-musl" in target for target in targets):
        entries.append(Entry("musl libc, in the Linux executables", "MIT",
                             ["Copyright © 2005-2020 Rich Felker, et al."]))
    react = (DASHBOARD / "react.js").read_text(encoding="utf-8")
    dom = (DASHBOARD / "react-dom.js").read_text(encoding="utf-8")
    version = one(r'\.version="([^"]+)"', react, "React version in react.js")
    if f'"{version}"' not in dom:
        fail(f"react-dom.js is not React {version}")
    modernizr = one(r"(Modernizr \S+) \(Custom Build\) \| MIT", dom, "Modernizr line in react-dom.js")
    entries.append(Entry(f"React {version}, in the dashboard", "MIT", [
        one(r"\* (Copyright .+)", react + dom, "React copyright line"),
        f"react-dom contains code from {modernizr}, under the MIT License.",
    ]))
    return entries


def version_key(entry: Entry) -> tuple[str, list[int], str]:
    name, _, version = entry.name.partition(" ")
    return name, [int(part) for part in re.findall(r"\d+", version)], version


def render(entries: list[Entry]) -> str:
    # One section per distinct text, compared without line breaks. The sections of a license come
    # together, licenses in the order of first use and a license's texts in theirs.
    # A license used with two different texts gets a numbered section for each.
    sections: dict[str, dict[str, str]] = {}
    for entry in entries:
        texts = sections.setdefault(entry.license, {})
        if entry.terms:
            texts.setdefault(" ".join(entry.terms.split()), entry.terms)
    for license, texts in sections.items():
        if not texts:
            fail(f"no license file shows the {license} terms")

    def section(entry: Entry) -> str:
        texts = sections[entry.license]
        title = LICENSES[entry.license].title
        if len(texts) == 1:
            return title
        key = " ".join(entry.terms.split()) if entry.terms else next(iter(texts))
        return f"{title}, text {list(texts).index(key) + 1}"

    out = [HEADER]
    for entry in entries:
        out.append(f"{entry.name}, {section(entry)}\n")
        out.extend(f"    {line}\n" for line in entry.notices)
    for license, texts in sections.items():
        for number, terms in enumerate(texts.values(), 1):
            title = LICENSES[license].title + (f", text {number}" if len(texts) > 1 else "")
            out.append(f"\n{RULE}\n{title}\n\n{terms}\n")
    return "".join(out)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the committed notices are out of date")
    args = parser.parse_args()
    targets = release_targets()
    crates = sorted(crate_entries(targets), key=version_key)
    text = render(runtime_entries(targets) + crates)
    if not args.check:
        OUTPUT.write_text(text, encoding="utf-8", newline="\n")
        return
    current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
    if current != text:
        diff = difflib.unified_diff(current.splitlines(), text.splitlines(), "committed", "expected", lineterm="")
        print("\n".join(list(diff)[:80]))
        fail(f"{OUTPUT.relative_to(ROOT).as_posix()} is out of date; run python3 tools/third_party_licenses.py")


if __name__ == "__main__":
    main()
