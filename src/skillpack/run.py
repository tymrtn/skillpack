"""Execute a sealed *executable* class and return only its result — never its source.

This is the SEALED-EXECUTABLE toolchain. An author can seal a unit of substance that is not
prose but *code*: Python source defining a single entry point ``run(input: dict) -> dict``. An
authorized consumer runs it with :func:`run_class` (CLI: ``skillpack run``) and gets back only
the JSON result. The source is decrypted, executed, and discarded without ever crossing a
consumer-visible boundary — not stdout, not the return value, not an error message, not a
traceback.

How the firewall holds:

* **Decryption reuses the gated path.** The plaintext is obtained through
  :meth:`LoadedPack.verbatim`, so every policy the format enforces for opening a class — signature
  integrity, provenance pin, license acceptance, custodial key release, AAD transplant-resistance,
  access logging — is enforced here too, unchanged. ``run`` is "open, then execute in isolation
  and hand back only the result"; it is never a second, weaker way in.
* **The source touches only a private file the runtime owns.** It is written to a freshly created
  ``0o700`` temp directory as a ``0o600`` file, executed, then the whole directory is removed in a
  ``finally``. The path is never printed. The bytes never return to the caller.
* **The child speaks only JSON-result on stdout.** A small bootstrap (:data:`_BOOTSTRAP`) imports
  the source, calls ``run(parsed_input)``, and prints exactly ``json.dumps(result)`` — nothing
  else. Python's own startup is silenced (``-B -E -s`` and an empty stdin) so no banner or path
  leaks onto the child's stdout.
* **Errors are sanitised, by construction.** If the sealed code raises, the bootstrap catches it
  inside the child and emits only ``type: message`` on *stderr* with ``traceback`` suppressed — a
  Python traceback quotes source lines, which would leak the very bytes we sealed, so we never let
  one out. The parent then raises :class:`RunError` with that already-sanitised, source-free
  detail. The parent additionally treats any unexpected child output defensively: it does not
  relay raw child stdout/stderr verbatim into an exception.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

from .load import LoadedPack, SkillpackError


class RunError(SkillpackError):
    """An executable class could not be run, or its code raised while running.

    Its message is always source-free: a missing/invalid entry point, a non-JSON input or result,
    a non-zero exit, or a sanitised ``type: message`` from the sealed code. A raw traceback from
    the sealed code never appears here — that would leak the protected source.
    """


class NotExecutable(RunError):
    """The named class is not declared with the ``executable`` representation."""


#: The child-side bootstrap. It runs in a subprocess with the sealed source as ``_skp_sealed`` on
#: an isolated path. It reads the parsed input as JSON from argv, imports the source as a module,
#: resolves ``run``, calls it, and prints ONLY ``json.dumps(result)`` to stdout. Any failure is
#: collapsed to a single ``RUNERR:<exception-type>`` line on stderr with the traceback suppressed.
#:
#: CRITICAL FIREWALL: a failure surfaces only the *exception type name*, never ``str(e)``. A
#: traceback quotes source lines, but the exception *message* is just as dangerous — sealed code
#: can raise ``RuntimeError(<a slice of its own source or a secret>)``, so propagating ``str(e)``
#: would be a source-/secret-exfiltration channel through the error path. The consumer learns
#: which *kind* of error occurred (enough to act) and nothing the sealed code could choose to put
#: in a message. The bootstrap itself is generic and carries none of the sealed logic, so it is
#: safe to surface its own marker.
_BOOTSTRAP = r"""
import importlib.util, json, sys

def _fail(msg):
    # One sanitised line on stderr; never a traceback, never sealed-code-controlled text.
    sys.stderr.write("RUNERR:" + msg + "\n")
    raise SystemExit(3)

src_path = sys.argv[1]
try:
    payload = json.loads(sys.argv[2])
except Exception:
    _fail("input is not valid JSON")

spec = importlib.util.spec_from_file_location("_skp_sealed", src_path)
mod = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(mod)
except BaseException as e:
    # Import-time error: report only the exception *type*, never its message (it may quote source).
    _fail("sealed module failed to import (" + type(e).__name__ + ")")

entry = getattr(mod, "run", None)
if entry is None or not callable(entry):
    _fail("sealed module defines no callable run(input: dict) -> dict")

try:
    result = entry(payload)
except BaseException as e:
    # Only the exception type name — str(e) is author-controlled and could carry source/secrets.
    _fail(type(e).__name__)

try:
    out = json.dumps(result)
except (TypeError, ValueError):
    _fail("run(...) returned a non-JSON-serialisable value")

# The ONLY thing this process ever writes to stdout: the JSON result.
sys.stdout.write(out)
"""


def is_executable_class(loaded: LoadedPack, class_name: str) -> bool:
    """True iff *class_name* declares the ``executable`` representation in the signed manifest."""
    for c in loaded.artifact["manifest"]["classes"]:
        if c["name"] == class_name:
            return "executable" in c.get("representations", [])
    return False


def run_class(
    loaded: LoadedPack,
    class_name: str,
    payload: dict,
    *,
    timeout: float = 30.0,
) -> dict:
    """Open the sealed ``executable`` class, run it on *payload*, and return only its result.

    The class's substance is decrypted through :meth:`LoadedPack.verbatim` (so all open-time
    policy is enforced), written to a private temp file the runtime alone can read, executed in a
    subprocess, and discarded. Only the parsed JSON result is returned to the caller. The source
    never appears in the return value, on stdout, or in any raised error.

    *payload* must be a JSON object (``dict``); the sealed ``run`` receives it as its single
    argument. Raises :class:`NotExecutable` if the class is not declared executable, and
    :class:`RunError` for every other failure — always with a source-free message.
    """
    if class_name not in loaded.class_names():
        raise RunError(
            f"no such class {class_name!r} in package {loaded.name!r}; "
            f"available classes: {', '.join(loaded.class_names())}"
        )
    if not is_executable_class(loaded, class_name):
        raise NotExecutable(
            f"class {class_name!r} is not declared executable; add \"executable\" to its "
            f"representations to run it (a class that also declares \"verbatim\" can still "
            f"be opened as text with `skillpack open`)"
        )
    if not isinstance(payload, dict):
        raise RunError("input must be a JSON object (dict), e.g. {} or {\"x\": 1}")

    # Decrypt through the gated path: signature, license, custodial key, AAD binding, and access
    # logging are all enforced here exactly as for `open`. The plaintext source lives only in this
    # local variable and the private temp file below — it never returns to the caller.
    # ``_for_execution=True`` bypasses ONLY the representation gate (this call is the declared
    # "executable" representation being exercised); every other policy check still applies.
    source = loaded.verbatim(class_name, _for_execution=True)

    # An isolated, owner-only directory the consumer never sees. mkdtemp creates it 0o700.
    workdir = tempfile.mkdtemp(prefix="skillpack-run-")
    try:
        src_path = os.path.join(workdir, "sealed.py")
        # Owner-only file. Write the bytes, then tighten the mode (umask-independent).
        with open(src_path, "w", encoding="utf-8") as fh:
            fh.write(source)
        try:
            os.chmod(src_path, 0o600)
        except OSError:
            pass

        # -B: no .pyc (no source-derived bytecode left on disk); -E -s: ignore env/user site so the
        # child is hermetic; -I would also blank sys.path[0], which we don't need. Empty stdin and
        # a captured stdout/stderr keep the child's only stdout channel the JSON result.
        proc = subprocess.run(
            [sys.executable, "-B", "-E", "-s", "-c", _BOOTSTRAP, src_path, json.dumps(payload)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=workdir,
        )
    except subprocess.TimeoutExpired:
        raise RunError(f"sealed code did not finish within {timeout:g}s") from None
    finally:
        # Remove the private dir (and the decrypted source file in it) regardless of outcome.
        shutil.rmtree(workdir, ignore_errors=True)

    if proc.returncode != 0:
        # The child collapses every failure into a single sanitised "RUNERR:<msg>" line on stderr.
        # We surface only that message. We NEVER relay raw child stderr/stdout verbatim — a defence
        # in depth so that even an unexpected child crash cannot funnel source bytes into an error.
        msg = _extract_runerr(proc.stderr)
        raise RunError(msg or f"sealed code exited with status {proc.returncode}")

    out = proc.stdout
    try:
        result = json.loads(out)
    except json.JSONDecodeError:
        # Do not echo `out` — defence in depth against any unexpected non-JSON child stdout.
        raise RunError("sealed code did not produce a JSON result") from None
    return result


def _extract_runerr(stderr: str) -> str | None:
    """Pull the single sanitised ``RUNERR:<msg>`` line the bootstrap emits; ignore everything else.

    By only honouring our own marker we guarantee that arbitrary child stderr (which could in some
    pathological case contain fragments of anything) is never relayed into a consumer-visible
    error. If no marker is present we return ``None`` and the caller uses a generic message.
    """
    for line in stderr.splitlines():
        if line.startswith("RUNERR:"):
            return line[len("RUNERR:"):].strip()
    return None
