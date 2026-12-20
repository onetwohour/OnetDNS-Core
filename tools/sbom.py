#!/usr/bin/env python3
"""Writes the CycloneDX SBOM of one OnetDNS release executable.

The components are the crates `cargo build -p onetdns --release --target TARGET` compiles on this
machine, as `cargo tree` resolves them with the same features. Crates linked into the executable
have scope "required". Crates that only run while it is compiled, proc-macros and what they and
build scripts use, have scope "excluded". crates.io crates carry their purl and the SHA-256 that
Cargo.lock records for the .crate file, and the executable's own SHA-256 names what the SBOM
describes. The output holds no path on the build machine.

usage: sbom.py TARGET EXECUTABLE OUTPUT
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tomllib
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "onetdns"
PRODUCT = "OnetDNS"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


class Crate(NamedTuple):
    name: str
    version: str
    license: str


def cargo_tree(target: str, edges: str) -> list[tuple[int, Crate]]:
    out = subprocess.run(
        ["cargo", "tree", "-p", PACKAGE, "--target", target, "-e", edges, "--prefix", "depth",
         "--format", "{p}|{l}", "--locked", "--offline"],
        cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True, encoding="utf-8",
    ).stdout
    lines = []
    for line in out.splitlines():
        digits = len(line) - len(line.lstrip("0123456789"))
        # A path dependency's package ends with its directory, which may hold `|`; a license cannot.
        package, license = line[digits:].removesuffix(" (*)").rsplit("|", 1)
        name, version = package.split(" ", 2)[:2]
        lines.append((int(line[:digits]), Crate(name, version.removeprefix("v"), license)))
    return lines


def dependencies(lines: list[tuple[int, Crate]]) -> dict[Crate, set[Crate]]:
    """What each crate in the tree depends on, the root first."""
    depends: dict[Crate, set[Crate]] = {}
    path: list[Crate] = []
    for depth, crate in lines:
        depends.setdefault(crate, set())
        del path[depth:]
        if path:
            depends[path[-1]].add(crate)
        path.append(crate)
    return depends


def licenses(expression: str) -> list[dict[str, str]]:
    if not expression:
        return []
    # Cargo still reads the old `MIT/Apache-2.0` form as an OR; SPDX does not.
    return [{"expression": " OR ".join(part.strip() for part in expression.split("/"))}]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", help="the Rust target triple the executable was built for")
    parser.add_argument("executable", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    depends = dependencies(cargo_tree(args.target, "normal,build"))
    linked = {crate for _, crate in cargo_tree(args.target, "normal,no-proc-macro")}
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    locked = {(package["name"], package["version"]): package for package in lock["package"]}
    for crate in depends:
        source = locked[crate.name, crate.version].get("source")
        if source not in (None, REGISTRY):
            raise SystemExit(f"{crate.name} {crate.version} comes from {source}, not crates.io")

    def ref(crate: Crate) -> str:
        if "source" in locked[crate.name, crate.version]:
            return f"pkg:cargo/{crate.name}@{quote(crate.version, safe='')}"
        return f"{crate.name}@{crate.version}"

    root = next(iter(depends))
    components = []
    for crate in sorted(depends.keys() - {root}):
        component = {
            "type": "library",
            "bom-ref": ref(crate),
            "name": crate.name,
            "version": crate.version,
            "scope": "required" if crate in linked else "excluded",
        }
        package = locked[crate.name, crate.version]
        if "source" in package:
            component["purl"] = component["bom-ref"]
            component["hashes"] = [{"alg": "SHA-256", "content": package["checksum"]}]
        if found := licenses(crate.license):
            component["licenses"] = found
        components.append(component)

    with args.executable.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": ref(root),
                "name": PRODUCT,
                "version": root.version,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "licenses": licenses(root.license),
            },
            "properties": [{"name": "cdx:rustc:sbom:target:triple", "value": args.target}],
        },
        "components": components,
        "dependencies": [
            {"ref": ref(crate), "dependsOn": sorted(map(ref, depends[crate]))}
            for crate in sorted(depends)
        ],
    }
    args.output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
