from __future__ import annotations

from pathlib import Path

import pytest

from skillpack import crypto
from skillpack.pack import pack

EXAMPLE = Path(__file__).parents[1] / "examples" / "secure-review-pack"


@pytest.fixture
def signing_key():
    return crypto.generate_signing_key()


@pytest.fixture
def packed(signing_key):
    """Pack the example pack; return (artifact, custodial_keys_by_key_id)."""
    result = pack(EXAMPLE, signing_key, created="2026-06-13")
    by_key_id = {
        f"{result.artifact['manifest']['name']}:{cls}": k
        for cls, k in result.custodial_keys.items()
    }
    return result.artifact, by_key_id


@pytest.fixture
def key_provider(packed):
    _, by_key_id = packed
    # The loader now passes a context dict (see load.KeyProvider); release by key_id.
    return lambda ctx: bytes.fromhex(by_key_id[ctx["key_id"]]) if ctx.get("key_id") in by_key_id else None
