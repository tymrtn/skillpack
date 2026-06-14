"""Load and selectively open a ``.skillpack`` artifact.

The loader enforces policy at consume time:

* **Integrity first.** It verifies the signature before exposing anything. A tampered package
  raises ``SignatureInvalid``.
* **Provenance is opt-in.** A signature only proves the artifact was signed by *some* key that
  travels inside it — that is integrity, not authorship. To prove *who* signed it, pass
  ``expect_public_key`` (a key you trust out of band); the loader then requires the artifact's
  key to match and raises ``ProvenanceMismatch`` otherwise. Never infer authorship from a bare
  self-signed package.
* **The signed manifest is the source of truth.** Opening a class's verbatim substance is
  driven by the manifest's declared ``tier``/``custody``, and the loader rejects an artifact
  whose substance blob does not match what its manifest declares (``PolicyViolation``).
* **License acceptance is a floor.** It is required when *either* the global license or the
  class declares it — a class cannot opt out of a globally required acceptance.
* **Attribution log.** Each open appends a timestamped, artifact-bound entry to ``access_log``;
  ``write_access_log()`` persists it as append-only JSONL. It records what was opened, when, and
  from which signed package — but it is not non-repudiable without an external identity binding
  for the *opener* (see the README "Known limitations").
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import crypto
from .pack import FORMAT, artifact_digest, canonical_digest


class SkillpackError(Exception):
    pass


class SignatureInvalid(SkillpackError):
    pass


class ProvenanceMismatch(SignatureInvalid):
    pass


class PolicyViolation(SkillpackError):
    pass


class LicenseNotAccepted(SkillpackError):
    pass


class KeyUnavailable(SkillpackError):
    pass


#: A key_provider receives a *context* describing the request and returns raw key bytes (or
#: None to deny). The context binds the release decision to the specific artifact and signer,
#: not merely to a reusable name — so a custodian can refuse keys for the wrong package/signer.
KeyProvider = Callable[[dict], "bytes | None"]


@dataclass
class LoadedPack:
    artifact: dict
    accepted_license: bool
    key_provider: KeyProvider | None
    provenance_pinned: bool = False
    access_log: list[dict] = field(default_factory=list)

    # --- always-open surface -------------------------------------------------
    @property
    def name(self) -> str:
        return self.artifact["manifest"]["name"]

    @property
    def license_terms(self) -> str:
        return self.artifact["manifest"]["license"]["terms"]

    @property
    def signer_fingerprint(self) -> str:
        return crypto.fingerprint(self.artifact["public_key"])

    @property
    def artifact_digest(self) -> str:
        return artifact_digest(self.artifact)

    def interface(self) -> str:
        return self.artifact["interface_md"]

    def class_names(self) -> list[str]:
        return [c["name"] for c in self.artifact["manifest"]["classes"]]

    def derived(self, class_name: str) -> dict:
        """The looser-policy representation — keyword index. No gate beyond signature."""
        return self.artifact["derived"][class_name]

    # --- gated verbatim access ----------------------------------------------
    def _class_meta(self, class_name: str) -> dict:
        for c in self.artifact["manifest"]["classes"]:
            if c["name"] == class_name:
                return c
        raise KeyError(class_name)

    @staticmethod
    def _check_policy(meta: dict, entry: dict) -> None:
        """Reject a substance blob that does not match its signed manifest tier.

        Without this, a loader would open content based on the *shape* of the blob (is there a
        bundled key?) rather than on what the signed manifest promised — so a package whose
        manifest says ``custodial`` could still open from a bundled key. The manifest wins.
        """
        name = meta["name"]
        tier = meta["tier"]
        sealed = bool(entry.get("sealed"))
        has_bundled = "bundled_key" in entry
        if tier == "signed":
            if sealed or has_bundled:
                raise PolicyViolation(f"class {name!r}: manifest tier 'signed' but substance is sealed")
        elif tier == "bundled-key":
            if not sealed or not has_bundled:
                raise PolicyViolation(f"class {name!r}: manifest tier 'bundled-key' but substance has no bundled key")
        elif tier == "custodial":
            if not sealed or has_bundled:
                raise PolicyViolation(f"class {name!r}: manifest tier 'custodial' but substance is unsealed or carries a bundled key")
        else:
            raise PolicyViolation(f"class {name!r}: unknown tier {tier!r}")

    def verbatim(self, class_name: str) -> str:
        meta = self._class_meta(class_name)
        entry = self.artifact["substance"][class_name]
        self._check_policy(meta, entry)

        # License acceptance: global is a floor, a class cannot opt out of it.
        global_required = bool(self.artifact["manifest"]["license"].get("acceptance_required"))
        class_required = bool(meta["access"]["license_acceptance_required"])
        if (global_required or class_required) and not self.accepted_license:
            raise LicenseNotAccepted(
                f"class {class_name!r} requires license acceptance; "
                f"load with accept_license=True after presenting:\n{self.license_terms}"
            )

        tier = meta["tier"]
        if tier == "signed":
            text = entry["text"]
        elif tier == "bundled-key":
            key = bytes.fromhex(entry["bundled_key"])
            text = crypto.open_sealed(key, entry, associated_data=class_name.encode()).decode("utf-8")
        else:  # custodial
            if self.key_provider is None:
                raise KeyUnavailable(f"class {class_name!r} is custodial; no key_provider supplied")
            context = {
                "key_id": entry["key_id"],
                "class": class_name,
                "package": self.name,
                "artifact_digest": self.artifact_digest,
                "signer": self.artifact["public_key"],
                "signer_fingerprint": self.signer_fingerprint,
            }
            key = self.key_provider(context)
            if key is None:
                raise KeyUnavailable(f"custodian denied key for {entry['key_id']!r}")
            text = crypto.open_sealed(key, entry, associated_data=class_name.encode()).decode("utf-8")

        if meta["access"]["log_access"]:
            self.access_log.append(
                {
                    "open_id": uuid.uuid4().hex,
                    "at": datetime.now(timezone.utc).isoformat(),
                    "class": class_name,
                    "tier": tier,
                    "artifact_digest": self.artifact_digest,
                    "signer": self.signer_fingerprint,
                    "provenance_pinned": self.provenance_pinned,
                }
            )
        return text

    def write_access_log(self, path: str | Path) -> int:
        """Append the access log to a durable JSONL sink; returns the number of entries written.

        Each entry is timestamped and bound to the artifact digest, so it is a real, append-only
        record of what was opened, when, and from which signed package. It is NOT, on its own,
        non-repudiable: tying an open to the *opener's* verified identity requires an external
        identity system (see the README "Known limitations").
        """
        with open(path, "a", encoding="utf-8") as fh:
            for entry in self.access_log:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return len(self.access_log)


def load(
    artifact: dict,
    *,
    accept_license: bool = False,
    key_provider: KeyProvider | None = None,
    expect_public_key: str | None = None,
) -> LoadedPack:
    """Verify and wrap an artifact.

    ``expect_public_key`` (hex) pins provenance: the artifact's signer must match it, or
    ``ProvenanceMismatch`` is raised. Omit it to get integrity only (self-signed).
    """
    if artifact.get("format") != FORMAT:
        raise SkillpackError(f"unknown format {artifact.get('format')!r}; expected {FORMAT!r}")
    pub = artifact.get("public_key", "")
    if not crypto.verify(pub, artifact.get("signature", ""), canonical_digest(artifact)):
        raise SignatureInvalid("package signature does not verify — tampered or wrong key")

    pinned = False
    if expect_public_key is not None:
        if pub.strip().lower() != expect_public_key.strip().lower():
            raise ProvenanceMismatch(
                f"signer {crypto.fingerprint(pub)} does not match the expected key "
                f"{crypto.fingerprint(expect_public_key)}"
            )
        pinned = True

    return LoadedPack(
        artifact=artifact,
        accepted_license=accept_license,
        key_provider=key_provider,
        provenance_pinned=pinned,
    )
