"""Manifest: the author's declaration of what a package is and how it is protected.

A package source directory looks like::

    secure-review-pack/
      manifest.toml        # this file
      interface.md         # the readable, public interface (never sealed)
      substance/
        <class>.md         # one file per declared class of substance

The manifest names the package, carries its license terms, declares the public interface,
and lists one ``[class.<name>]`` table per unit of substance with its three policy knobs.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from .policy import Access, ClassPolicy, Custody, Tier


@dataclass(frozen=True)
class License:
    spdx: str
    terms: str
    acceptance_required: bool = True


@dataclass(frozen=True)
class Manifest:
    name: str
    version: str
    author: str
    license: License
    #: Free-form, human + machine readable declaration of the package's public interface.
    #: Stays cleartext in every tier — discovery and audit must always work.
    interface_summary: str
    classes: tuple[ClassPolicy, ...]
    #: Optional mapping from a class name to the consuming runtime's vocabulary, e.g.
    #: {"insecure_code": "insecure_code"} to address an Imbue vet issue code. Names only —
    #: addressing an interface is interop, not redistribution of the target's content.
    interop: dict[str, str]

    def class_by_name(self, name: str) -> ClassPolicy:
        for c in self.classes:
            if c.name == name:
                return c
        raise KeyError(name)


def _parse_class(name: str, table: dict) -> ClassPolicy:
    tier = Tier(table["tier"])
    custody = Custody(table.get("custody", "none"))
    access = Access(
        license_acceptance_required=bool(table.get("license_acceptance_required", True)),
        log_access=bool(table.get("log_access", True)),
    )
    reps = tuple(table.get("representations", ["verbatim"]))
    policy = ClassPolicy(name=name, tier=tier, custody=custody, access=access, representations=reps)
    policy.validate()
    return policy


def load_manifest(source_dir: str | Path) -> Manifest:
    source_dir = Path(source_dir)
    data = tomllib.loads((source_dir / "manifest.toml").read_text(encoding="utf-8"))

    pkg = data["package"]
    lic = data["license"]
    classes = tuple(
        _parse_class(name, table) for name, table in sorted(data.get("class", {}).items())
    )
    if not classes:
        raise ValueError("manifest declares no [class.*] tables")

    return Manifest(
        name=pkg["name"],
        version=str(pkg["version"]),
        author=pkg["author"],
        license=License(
            spdx=lic["spdx"],
            terms=lic["terms"].strip(),
            acceptance_required=bool(lic.get("acceptance_required", True)),
        ),
        interface_summary=(source_dir / pkg.get("interface", "interface.md")).read_text(encoding="utf-8"),
        classes=classes,
        interop=dict(data.get("interop", {})),
    )
