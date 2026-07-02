"""skillpack — a reference implementation of the *compiled skill package* format.

A compiled skill package is a third distribution model for AI-agent skills, alongside naked
source and a hosted API: an owned artifact that is signed, carries its own license terms, and
is selectively opaque (readable interface, protected substance). This package implements the
format end to end — pack, sign, load, gate, and an adapter that renders a pack into Imbue
vet's ``guides.toml`` interface.

It is a demonstration of a *format*, not a product, and not a fork of vet. See the README.
"""

from __future__ import annotations

from .load import (
    KeyUnavailable,
    LicenseNotAccepted,
    LoadedPack,
    MalformedArtifact,
    PolicyViolation,
    ProvenanceMismatch,
    SignatureInvalid,
    SkillpackError,
    load,
    loads,
)
from .manifest import Manifest, load_manifest
from .pack import PackResult, pack, write_artifact
from .policy import Access, ClassPolicy, Custody, Tier

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "pack",
    "PackResult",
    "write_artifact",
    "load",
    "loads",
    "LoadedPack",
    "load_manifest",
    "Manifest",
    "Tier",
    "Custody",
    "Access",
    "ClassPolicy",
    "SkillpackError",
    "MalformedArtifact",
    "SignatureInvalid",
    "ProvenanceMismatch",
    "PolicyViolation",
    "LicenseNotAccepted",
    "KeyUnavailable",
]
