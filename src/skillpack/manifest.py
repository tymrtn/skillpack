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
    #: Optional semantic version string. ``None`` when ``[package]`` omits ``version`` — a pack
    #: may be unversioned. When present it is surfaced cleartext by ``inspect`` and drives the
    #: version-delta line in ``diff``; it is never inferred or auto-bumped by the tool.
    version: str | None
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
    policy = ClassPolicy(
        name=name,
        tier=tier,
        custody=custody,
        access=access,
        representations=reps,
        derived_verbatim=bool(table.get("derived_verbatim", False)),
    )
    policy.validate()
    return policy


def _merge_class_defaults(defaults: dict, table: dict) -> dict:
    """Overlay a per-class ``table`` onto package-wide ``[class.defaults]``.

    Defaults cut boilerplate: an author declares ``[class.defaults]`` once (e.g. ``tier`` and
    ``log_access``) and each ``[class.<name>]`` overrides only what differs. The per-class
    value always wins; ``representations`` is replaced wholesale (not concatenated) so a class
    can shrink the default set, which a merge-append could not express.
    """
    merged = dict(defaults)
    merged.update(table)
    return merged


def load_manifest(source_dir: str | Path) -> Manifest:
    source_dir = Path(source_dir)
    data = tomllib.loads((source_dir / "manifest.toml").read_text(encoding="utf-8"))

    pkg = data["package"]
    lic = data["license"]
    # Optional [class.defaults]: package-wide defaults overlaid under each real class table.
    # It is a reserved name, not a unit of substance, so it never becomes a ClassPolicy.
    raw_classes = dict(data.get("class", {}))
    defaults = raw_classes.pop("defaults", {})
    classes = tuple(
        _parse_class(name, _merge_class_defaults(defaults, table))
        for name, table in sorted(raw_classes.items())
    )
    if not classes:
        raise ValueError("manifest declares no [class.*] tables")

    # version is OPTIONAL: a pack may be unversioned. Only stringify a value that was supplied,
    # so an absent key stays None (and round-trips as "no version") rather than the string "None".
    raw_version = pkg.get("version")
    version = str(raw_version) if raw_version is not None else None

    return Manifest(
        name=pkg["name"],
        version=version,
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
