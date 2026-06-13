"""Load and selectively open a ``.skillpack`` artifact.

The loader is where the policy is *enforced* at consume time:

* It always verifies the signature first. A tampered or unsigned package raises before any
  content is exposed.
* The interface and the derived representations are available to anyone who can verify the
  package — that is the point of keeping them cleartext.
* Opening a class's *verbatim* substance is gated. A SIGNED class is already cleartext. A
  BUNDLED_KEY class opens with the key that rode along (honest obfuscation). A CUSTODIAL
  class needs a key from a ``key_provider`` — without it, ``KeyUnavailable`` is raised.
* If a class requires license acceptance, the caller must pass ``accept_license=True`` (a
  stand-in for a real click-through / signed acceptance). Every open is recorded in
  ``access_log`` for attribution.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from . import crypto
from .pack import FORMAT, canonical_digest


class SkillpackError(Exception):
    pass


class SignatureInvalid(SkillpackError):
    pass


class LicenseNotAccepted(SkillpackError):
    pass


class KeyUnavailable(SkillpackError):
    pass


#: A key_provider maps a custodial key_id -> raw key bytes (or None to deny).
KeyProvider = Callable[[str], "bytes | None"]


@dataclass
class LoadedPack:
    artifact: dict
    accepted_license: bool
    key_provider: KeyProvider | None
    access_log: list[dict] = field(default_factory=list)

    # --- always-open surface -------------------------------------------------
    @property
    def name(self) -> str:
        return self.artifact["manifest"]["name"]

    @property
    def license_terms(self) -> str:
        return self.artifact["manifest"]["license"]["terms"]

    def interface(self) -> str:
        return self.artifact["interface_md"]

    def class_names(self) -> list[str]:
        return [c["name"] for c in self.artifact["manifest"]["classes"]]

    def derived(self, class_name: str) -> dict:
        """The looser-policy representation — summary + keyword index. No gate beyond signature."""
        return self.artifact["derived"][class_name]

    # --- gated verbatim access ----------------------------------------------
    def _class_meta(self, class_name: str) -> dict:
        for c in self.artifact["manifest"]["classes"]:
            if c["name"] == class_name:
                return c
        raise KeyError(class_name)

    def verbatim(self, class_name: str) -> str:
        meta = self._class_meta(class_name)
        entry = self.artifact["substance"][class_name]

        if meta["access"]["license_acceptance_required"] and not self.accepted_license:
            raise LicenseNotAccepted(
                f"class {class_name!r} requires license acceptance; "
                f"load with accept_license=True after presenting:\n{self.license_terms}"
            )

        if not entry.get("sealed"):
            text = entry["text"]
        elif "bundled_key" in entry:  # BUNDLED_KEY tier
            key = bytes.fromhex(entry["bundled_key"])
            text = crypto.open_sealed(key, entry, associated_data=class_name.encode()).decode("utf-8")
        else:  # CUSTODIAL tier
            if self.key_provider is None:
                raise KeyUnavailable(f"class {class_name!r} is custodial; no key_provider supplied")
            key = self.key_provider(entry["key_id"])
            if key is None:
                raise KeyUnavailable(f"custodian denied key for {entry['key_id']!r}")
            text = crypto.open_sealed(key, entry, associated_data=class_name.encode()).decode("utf-8")

        if meta["access"]["log_access"]:
            self.access_log.append({"class": class_name, "tier": meta["tier"], "opened": True})
        return text


def load(
    artifact: dict,
    *,
    accept_license: bool = False,
    key_provider: KeyProvider | None = None,
) -> LoadedPack:
    if artifact.get("format") != FORMAT:
        raise SkillpackError(f"unknown format {artifact.get('format')!r}; expected {FORMAT!r}")
    if not crypto.verify(artifact["public_key"], artifact.get("signature", ""), canonical_digest(artifact)):
        raise SignatureInvalid("package signature does not verify — tampered or wrong key")
    return LoadedPack(artifact=artifact, accepted_license=accept_license, key_provider=key_provider)
