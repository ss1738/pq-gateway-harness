"""Turn a startup failure into an evidence-backed diagnosis.

Rules that keep it honest:

* Every conclusion cites the gateway's own error text (`error_lines`) with log line numbers.
* A claim about an image ("this path is absent") is checked by running a command in that image
  (`verified`, `evidence`), not assumed.
* Whose problem it is (`responsibility`) is decided by comparing with the official image: probed
  live when it is available locally, otherwise from recorded measurements (lower confidence).
* Confidence is a function of what was verified, not of how plausible the explanation sounds:
    HIGH   exact error text AND at least one independently verified condition
    MEDIUM exact error text, nothing independently verified
    LOW    heuristic only. UNKNOWN_STARTUP_FAILURE is always LOW.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

from pq_gateway_harness.diagnostics import extract
from pq_gateway_harness.diagnostics.model import Diagnostic
from pq_gateway_harness.diagnostics.probe import Probe
from pq_gateway_harness.knowledge import Knowledge, digests_match
from pq_gateway_harness.policies.spec import OBSOLETE_GROUPS

_CLASSICAL_GROUPS = {
    "x25519", "x448", "secp256r1", "prime256v1", "p-256", "secp384r1", "p-384", "secp521r1", "p-521",
    "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192",
}  # fmt: skip
_PQ_GROUPS = {
    "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "mlkem512", "mlkem768", "mlkem1024",
    "x25519kyber768draft00", "secp256r1kyber768draft00",
}  # fmt: skip
_RELATED_KEYWORD = {"ssl-default-server-curves": "ssl-default-bind-curves"}
_FILE_CATEGORY = {
    "missing_include": ("MISSING_FILE", "include file"),
    "missing_file": ("MISSING_FILE", "file"),
    "missing_certificate": ("MISSING_CERTIFICATE_OR_KEY", "certificate or key"),
    "missing_dhparam": ("MISSING_DHPARAM", "DH parameter file"),
    "missing_lua": ("MISSING_LUA_FILE_OR_MODULE", "Lua file"),
    "missing_errorfile": ("MISSING_ERRORFILE", "error file"),
}


@dataclass
class FailureContext:
    key: str
    gateway: str  # nginx | haproxy
    gateway_config_path: str  # where the config is mounted in the container
    image_ref: str
    image_digest: str | None
    gateway_version: str | None
    tls_library: dict[str, Any]
    official_status: str  # official | name_matches_digest_differs | custom (see Knowledge.official_status)
    config_id: str
    config_sha256: str
    config_text: str  # the text that was actually tested (mutated text for a mutation)
    config_bundle_path: str | None
    phase: str | None
    legacy_category: str  # pattern-layer category from docker/classify.py
    legacy_summary: str
    log_path: str | None  # relative to the run directory
    log_text: str
    capability: dict[str, Any] | None
    knowledge: Knowledge
    probe: Probe | None = None
    mount_targets: list[str] = field(default_factory=list)  # container paths the harness supplies
    capability_log: str | None = None

    @property
    def is_official(self) -> bool:
        return self.official_status == "official"


@dataclass
class _Official:
    has: bool | None  # does the official image have the path / behaviour?
    source: str | None  # target_is_official | live_reference | recorded_measurement
    detail: str
    evidence: list[dict[str, Any]] = field(default_factory=list)


def _supplied(ctx: FailureContext, path: str) -> bool:
    return any(path == m or path.startswith(m.rstrip("/") + "/") for m in ctx.mount_targets)


def _confidence(verified: list[str], matched: bool = True) -> tuple[str, str]:
    if not matched:
        return "LOW", "heuristic only: the gateway output did not state the cause"
    if verified:
        return (
            "HIGH",
            f"the gateway's exact error text, plus {len(verified)} independently verified condition(s)",
        )
    return "MEDIUM", "pattern match on the gateway's error text; no independent verification was possible"


def _official_view(ctx: FailureContext, path: str, target_has: bool | None) -> _Official:
    """Does the official image have `path`? Prefer observation over recorded measurement."""
    if ctx.is_official:
        return _Official(
            target_has, "target_is_official", "the target image is the official image, so its behaviour is the official behaviour"
        )  # fmt: skip
    ref = ctx.knowledge.reference_for(ctx.gateway, ctx.gateway_version)
    if ref is None:
        return _Official(None, None, "no official reference image is recorded for this gateway version")
    skipped: list[dict[str, Any]] = []
    live = bool(ctx.probe and ctx.probe.image_available(ref.ref))
    if live and ctx.probe:
        local = ctx.probe.image_digests(ref.ref)
        if not digests_match(local, [ref.digest, ref.image_id]):
            # The local tag moved or was rebuilt: it is no longer the image the facts describe.
            live = False
            skipped.append({"kind": "official_status", "claim": f"local {ref.ref} is not the recorded official image "
                            f"(local digests {local}, recorded {ref.digest}); not used as the comparison baseline"})  # fmt: skip
    if live and ctx.probe:
        check = ctx.probe.path(ref.ref, path)
        if check.exists is not None:
            return _Official(
                check.exists, "live_reference",
                f"checked directly in the official reference image {ref.ref}",
                [{"kind": "image_probe", "claim": f"{path} {'exists' if check.exists else 'is absent'} in {ref.ref}", **check.to_dict()}],
            )  # fmt: skip
    fact = ref.paths.get(path)
    if fact is None:
        return _Official(None, None, f"{path} was never measured in the official image {ref.ref}", skipped)
    return _Official(
        fact, "recorded_measurement",
        f"recorded measurement of {ref.ref} ({ref.gateway_version}, {ref.digest}) on {ctx.knowledge.measured_utc}; "
        "the reference image is not available locally to re-check",
        [{"kind": "recorded_measurement", "knowledge_version": ctx.knowledge.version, "image": ref.ref, "digest": ref.digest,
          "fact": f"{path} {'exists' if fact else 'is absent'}", "measured_utc": ctx.knowledge.measured_utc}, *skipped],
    )  # fmt: skip


def _skeleton(ctx: FailureContext, errs: list[dict[str, Any]]) -> Diagnostic:
    evidence: list[dict[str, Any]] = []
    if ctx.log_path:
        evidence.append(
            {"kind": "gateway_output", "path": ctx.log_path, "lines": [e["log_line"] for e in errs],
             "text": errs[0]["text"] if errs else None}
        )  # fmt: skip
    return Diagnostic(
        key=ctx.key, gateway=ctx.gateway, phase=ctx.phase,
        image={"ref": ctx.image_ref, "digest": ctx.image_digest, "official_status": ctx.official_status},
        gateway_version=ctx.gateway_version, tls_library=ctx.tls_library,
        config={"id": ctx.config_id, "sha256": ctx.config_sha256, "bundle_path": ctx.config_bundle_path},
        category="UNKNOWN_STARTUP_FAILURE", responsibility="UNKNOWN", confidence="LOW",
        confidence_reason="", subject=None, explanation="", suggested_action="",
        expected_in_official_image={"status": "unknown", "detail": ""},
        error_lines=errs, evidence=evidence, legacy_category=ctx.legacy_category,
        knowledge_version=ctx.knowledge.version,
    )  # fmt: skip


def _locate(ctx: FailureContext, d: Diagnostic, errs: list[dict[str, Any]], subject: str | None) -> None:
    """Config file/line/directive: from the gateway's own message if it gave one, else by searching
    the config for the subject, accepted only when exactly one line matches."""
    for e in errs:
        loc = extract.log_location(ctx.gateway, e["text"])
        if loc:
            file, number = loc
            main = file == ctx.gateway_config_path
            text = extract.config_line(ctx.config_text, number) if main else None
            d.location = {"file": file, "line": number, "text": text, "directive": extract.directive_of(text),
                          "source": "gateway_error"}  # fmt: skip
            if main and text:
                d.evidence.append(
                    {"kind": "config", "path": ctx.config_bundle_path, "line": number, "text": text}
                )
            return
    if subject:
        found = extract.find_unique_line(ctx.config_text, subject)
        if found:
            number = found
            text = extract.config_line(ctx.config_text, number)
            d.location = {"file": ctx.gateway_config_path, "line": number, "text": text,
                          "directive": extract.directive_of(text), "source": "config_search"}  # fmt: skip
            d.evidence.append(
                {"kind": "config", "path": ctx.config_bundle_path, "line": number, "text": text}
            )


def _finish(d: Diagnostic, verified: list[str], matched: bool = True) -> Diagnostic:
    d.verified = verified
    d.confidence, d.confidence_reason = _confidence(verified, matched)
    return d


# ---- cases -------------------------------------------------------------------------------


def _missing_path(
    ctx: FailureContext, d: Diagnostic, path: str | None, *, runtime_dir: bool = False
) -> Diagnostic:
    category, label = _FILE_CATEGORY.get(ctx.legacy_category, ("MISSING_FILE", "file"))
    if runtime_dir:
        category, label = "MISSING_RUNTIME_DIRECTORY", "runtime directory"
    if path is None:
        d.category = "UNKNOWN_STARTUP_FAILURE"
        d.explanation = "The gateway reported a missing file but the path could not be read from its message."
        d.suggested_action = "Read the saved gateway output named in the evidence."
        return _finish(d, [], matched=False)
    target = posixpath.dirname(path) if runtime_dir else path
    d.category, d.subject = category, target
    verified: list[str] = []
    check = ctx.probe.path(ctx.image_ref, target) if ctx.probe else None
    if check is not None:
        d.evidence.append({"kind": "image_probe", "claim": f"{target} {'exists' if check.exists else 'is absent'} "
                           f"in {ctx.image_ref}", **check.to_dict()})  # fmt: skip
    absent = check is not None and check.exists is False
    if absent:
        verified.append(f"{target} is absent in the target image {ctx.image_ref}")
    if not _supplied(ctx, target):
        verified.append("no harness mount, certificate provisioning or tmpfs supplies this path")
    official = _official_view(ctx, target, check.exists if check else None)
    d.evidence += official.evidence
    if check is not None and check.exists is True:
        d.responsibility, d.confidence = "UNKNOWN", "LOW"
        d.explanation = (f"The gateway could not open {target}, but it exists in the image. The cause may be a "
                         "permission problem or a path that differs at run time.")  # fmt: skip
        d.suggested_action = "Check file permissions and the user the gateway runs as; read the saved output."
        d.expected_in_official_image = {"status": "unknown", "detail": official.detail}
        return _finish(d, verified, matched=False)

    divergence = official.has is True and not ctx.is_official
    if divergence:
        d.responsibility = "IMAGE_PACKAGING_DIVERGENCE"
        verified.append(f"the official reference image has {target} ({official.source})")
        d.expected_in_official_image = {
            "status": "no",
            "detail": f"the official image ships {target}; {official.detail}",
        }
        d.explanation = (f"The {label} {target} is missing from {ctx.image_ref}. The official image ships it, so this is a "
                         "packaging difference in the image under test, not a mistake in the config.")  # fmt: skip
        d.suggested_action = (f"Include {target} in the image (copy it from the official image), or point the config "
                              "at a path that exists in the target image.")  # fmt: skip
    elif official.has is True and ctx.is_official:
        d.responsibility = "UNKNOWN"
        d.expected_in_official_image = {
            "status": "unknown",
            "detail": "the official image is recorded as having this path",
        }
        d.explanation = (f"{target} is absent in {ctx.image_ref}, which is an official image, although it was recorded as "
                         "present. The tag may have changed since the recording.")  # fmt: skip
        d.suggested_action = "Re-run tools/record_official_image_facts.py against this image and compare."
        d.confidence_reason = "the recorded fact contradicts the observation"
        d.verified = verified
        d.confidence = "LOW"
        return d
    elif official.has is False and (runtime_dir or category == "MISSING_ERRORFILE"):
        d.responsibility = "ENVIRONMENT_LIMITATION"
        verified.append(f"the official image does not have {target} either ({official.source})")
        d.expected_in_official_image = {
            "status": "yes",
            "detail": f"the official image lacks {target} too; {official.detail}",
        }
        if runtime_dir:
            d.explanation = (f"The runtime directory {target} does not exist. The official image does not create it "
                             "either, so any config that binds a UNIX socket there fails the same way.")  # fmt: skip
            d.suggested_action = (f"Create {target} before the gateway starts (the harness manifest option "
                                  f"'tmpfs: [{target}]'), or use a TCP listener for testing.")  # fmt: skip
        else:
            d.explanation = (f"The error file path {target} is a distribution (Debian-style) location. The official "
                             "image does not ship it, so this is a path-portability limitation, not an image defect.")  # fmt: skip
            d.suggested_action = ("Use a path the official image provides (see docs/known-issues.md), or mount the "
                                  "error files with 'mounts:'.")  # fmt: skip
    elif official.has is None and not ctx.is_official:
        # Custom image and no official comparison available: divergence can be neither claimed nor ruled out.
        d.responsibility = "UNKNOWN"
        d.expected_in_official_image = {"status": "unknown", "detail": official.detail}
        d.explanation = (
            f"The {label} {target} is missing from {ctx.image_ref}. The official image could not be checked "
            f"({official.detail}), so whether this is a packaging divergence, an environment limitation or a "
            "config error is not established."
        )
        d.suggested_action = (
            "Pull the official image of the same version (docker pull) and re-run so the paths can be "
            f"compared, or confirm whether {target} should exist in your image."
        )
        _locate(ctx, d, d.error_lines, target if not runtime_dir else None)
        d.verified = verified
        d.confidence = "LOW"
        d.confidence_reason = (
            "the path is absent in the tested image but the official comparison was not possible"
        )
        return d
    else:
        d.responsibility = "CONFIG_ERROR"
        if official.has is False:
            verified.append(f"the official image does not have {target} either ({official.source})")
            d.expected_in_official_image = {
                "status": "yes",
                "detail": f"the official image lacks {target} too; {official.detail}",
            }
        else:
            d.expected_in_official_image = {"status": "unknown", "detail": official.detail}
        d.explanation = (f"The config references the {label} {target}, which does not exist in the test container and "
                         "was not provided.")  # fmt: skip
        d.suggested_action = ("Provide the file: add it under 'mounts:' in the manifest, or for certificates reference "
                              "/etc/pqgh/site.crt and site.key (haproxy: site.pem) or set 'provision_certs: true'.")  # fmt: skip
    _locate(ctx, d, d.error_lines, target if not runtime_dir else None)
    _finish(d, verified)
    if (
        d.responsibility != "CONFIG_ERROR"
        and official.source == "recorded_measurement"
        and d.confidence == "HIGH"
    ):
        # The comparison with the official image rests on an old recording, not an observation.
        d.confidence = "MEDIUM"
        d.confidence_reason = (
            "the gateway's exact error text and a verified absence in the target image, but the comparison with the "
            "official image is a recorded measurement, not a live check"
        )
    return d


def _unknown_directive(ctx: FailureContext, d: Diagnostic) -> Diagnostic:
    name = extract.rejected_directive(ctx.gateway, ctx.log_text)
    d.subject = name
    version = ctx.gateway_version or "unknown version"
    ref = f"{ctx.gateway} {version}"
    verified: list[str] = []
    if ctx.gateway_version:
        verified.append(f"the gateway version is {ctx.gateway_version} (read from the image)")
    facts = ctx.knowledge.keyword_facts(ctx.gateway, name) if name else {"accepted": [], "rejected": []}
    d.responsibility = "CONFIG_ERROR"
    if ctx.legacy_category == "unsupported_module":
        d.category = "UNSUPPORTED_MODULE"
        d.explanation = (f"{ctx.gateway} {version} does not recognise '{name}'. The name belongs to an optional module "
                         "that is not built into this image.")  # fmt: skip
        d.suggested_action = (
            "Use an image that includes the module (--image nginx=your/image) or remove the directive."
        )
        d.expected_in_official_image = {
            "status": "unknown",
            "detail": "module presence in the official image was not measured",
        }
        _locate(ctx, d, d.error_lines, None)
        d.verified = verified
        d.confidence, d.confidence_reason = "MEDIUM", ("the module is inferred from the directive's name; the build's module list was not checked")  # fmt: skip
        return d
    d.category = "UNKNOWN_DIRECTIVE"
    parts = [f"{ref} does not recognise the directive '{name}'."]
    if facts["rejected"] or facts["accepted"]:
        if facts["accepted"]:
            parts.append(f"It was measured as accepted on {', '.join(facts['accepted'])}.")
        if facts["rejected"]:
            parts.append(f"It was measured as rejected on {', '.join(facts['rejected'])}.")
        verified.append(f"'{name}' was measured against official images ({ctx.knowledge.measured_utc})")
        d.evidence.append({"kind": "recorded_measurement", "knowledge_version": ctx.knowledge.version,
                           "keyword": name, **facts, "measured_utc": ctx.knowledge.measured_utc})  # fmt: skip
        related = _RELATED_KEYWORD.get(name or "")
        if related:
            rel = ctx.knowledge.keyword_facts(ctx.gateway, related)
            if rel["accepted"]:
                parts.append(f"The related directive '{related}' is accepted on {', '.join(rel['accepted'])}; "
                             f"only the exact name '{name}' is version-specific.")  # fmt: skip
        status = "yes" if facts["rejected"] and ctx.is_official else "unknown"
        d.expected_in_official_image = {
            "status": status,
            "detail": ("the official image of this version rejects it too" if status == "yes"
                       else "see the measured versions in the explanation"),
        }  # fmt: skip
        d.suggested_action = (f"Use an image from a version that accepts '{name}'"
                              + (f" ({', '.join(facts['accepted'])})" if facts["accepted"] else "")
                              + ", or replace it with an alternative supported on this version after verifying its behaviour.")  # fmt: skip
    else:
        parts.append("The gateway's own syntax checker rejected it.")
        d.expected_in_official_image = {
            "status": "unknown",
            "detail": f"'{name}' was not measured against official images",
        }
        d.suggested_action = ("Check the spelling and the directive's documentation for this version, or use a newer image. "
                              "If a module provides it, use an image that includes the module.")  # fmt: skip
    d.explanation = " ".join(parts)
    _locate(ctx, d, d.error_lines, name)
    if d.location and d.location.get("text") and name and name in d.location["text"]:
        verified.append(f"'{name}' appears on config line {d.location['line']}")
    return _finish(d, verified)


def _quote(groups: list[str]) -> str:
    return ", ".join(f"'{g}'" for g in groups)


def _tls_limit(ctx: FailureContext, d: Diagnostic) -> Diagnostic:
    known = _CLASSICAL_GROUPS | _PQ_GROUPS
    rejected = extract.rejected_groups(ctx.log_text, known)
    groups = rejected.groups if rejected else []
    d.subject = ", ".join(groups) or None
    first = groups[0] if groups else None  # used to find the config line
    lib = ctx.tls_library
    libtxt = (
        f"{lib.get('name')} {lib.get('version')}" if lib.get("version") else "an unidentified TLS library"
    )
    cap = ctx.capability or {}
    verified: list[str] = []
    if rejected and rejected.basis == "list":
        return _rejected_list(ctx, d, rejected, libtxt)
    unrecognised = [g for g in groups if g.lower() not in known]
    if unrecognised:
        d.category, d.responsibility = "CONFIG_ERROR", "CONFIG_ERROR"
        plural = len(unrecognised) > 1
        d.explanation = (
            f"{ctx.gateway} rejected the group name{'s' if plural else ''} {_quote(unrecognised)}, which "
            f"{'are not recognised key-exchange groups' if plural else 'is not a recognised key-exchange group'} "
            "(for example a misspelling)."
        )
        d.suggested_action = (
            "Check the group name against the list your TLS library supports (openssl list -groups)."
        )
        d.expected_in_official_image = {
            "status": "yes",
            "detail": "any image would reject an unrecognised group name",
        }
        d.confidence_reason = (
            "the name is not in the harness's list of known groups; a very new group could be missing from it"
        )
        _locate(ctx, d, d.error_lines, unrecognised[0])
        d.verified = verified
        d.confidence = "MEDIUM"
        return d
    d.category, d.responsibility = "TLS_LIBRARY_CAPABILITY_LIMITATION", "TLS_LIBRARY_CAPABILITY_LIMITATION"
    d.expected_in_official_image = {
        "status": "yes",
        "detail": "the official image linked to the same TLS library behaves the same",
    }
    if lib.get("version"):
        verified.append(f"the image's TLS library is {libtxt} (read from the image)")
    if cap.get("capable") is False:
        verified.append("a capability probe on this image could not negotiate X25519MLKEM768")
        d.evidence.append({"kind": "capability_probe", "path": ctx.capability_log, "capable": False,
                           "evidence": cap.get("evidence")})  # fmt: skip
    d.explanation = (f"{ctx.gateway} {ctx.gateway_version} is linked to {libtxt}, which rejected the group "
                     f"{_quote(groups)}. ML-KEM hybrid groups need OpenSSL 3.5 or newer. This is a property of the "
                     "image's TLS library, not a mistake in the config.")  # fmt: skip
    d.suggested_action = ("Use an image built with OpenSSL 3.5+ (for example nginx 1.29, haproxy 3.2), or remove the "
                          "hybrid group for this image.")  # fmt: skip
    _locate(ctx, d, d.error_lines, first)
    if cap.get("capable") is True:
        d.responsibility, d.category = "UNKNOWN", "UNKNOWN_STARTUP_FAILURE"
        d.explanation = (f"{ctx.gateway} rejected the group {_quote(groups)} although a capability probe on this image "
                         "negotiated X25519MLKEM768. The cause is not established.")  # fmt: skip
        d.suggested_action = "Read the saved gateway output and compare the group list with the probe's."
        return _finish(d, verified, matched=False)
    if not verified:
        d.confidence_reason = (
            "pattern match on the error text; the TLS library version and capability are unknown"
        )
        d.confidence = "MEDIUM"
        return d
    return _finish(d, verified)


def _rejected_list(
    ctx: FailureContext, d: Diagnostic, rejected: extract.RejectedGroups, libtxt: str
) -> Diagnostic:
    """The library rejected a list in which every name is a known group, and did not say which entry.

    Obsolete draft hybrids are the usual cause on a current OpenSSL, but the message does not prove it,
    so they are named as candidates, not as the finding.
    """
    whole = rejected.whole_list or ":".join(rejected.groups)
    drafts = [g for g in rejected.groups if g.lower() in OBSOLETE_GROUPS]
    d.responsibility, d.category = "UNKNOWN", "UNKNOWN_STARTUP_FAILURE"
    d.subject = ", ".join(drafts or rejected.groups)
    d.expected_in_official_image = {"status": "unknown", "detail": ""}
    head = f"{ctx.gateway} ({libtxt}) rejected the group list '{whole}'; the error does not say which entry."
    if drafts:
        codes = ", ".join(f"{g} ({OBSOLETE_GROUPS[g.lower()]})" for g in drafts)
        d.explanation = (
            f"{head} The list contains {codes}, a pre-standard draft hybrid group that a current OpenSSL "
            "does not offer. That is the likely cause, not an established one."
        )
        d.suggested_action = (
            f"Remove {', '.join(drafts)} from the list (X25519MLKEM768 replaced it), then re-run."
        )
        d.confidence_reason = "the entry is inferred from the group's status; the gateway did not name it"
    else:
        d.explanation = f"{head} Every entry is a group name the harness knows."
        d.suggested_action = (
            "Test the entries one at a time, or compare them with `openssl list -tls-groups` in the image."
        )
        d.confidence_reason = "the gateway printed only the whole list"
    d.evidence.append({"kind": "group_list", "value": whole})
    _locate(ctx, d, d.error_lines, whole)
    return _finish(d, [f"the failing list is '{whole}' (from the gateway's own message)"], matched=False)


def _bind(ctx: FailureContext, d: Diagnostic) -> Diagnostic:
    d.category = "PORT_BIND_FAILURE"
    verified: list[str] = []
    in_use = ctx.legacy_category == "bind_conflict"
    ports = re.findall(r"(?:listen|bind)\s+(?:\S*:)?(\d+)", ctx.config_text)
    dup = sorted({p for p in ports if ports.count(p) > 1})
    if in_use and dup:
        d.responsibility = "CONFIG_ERROR"
        verified.append(f"the config itself binds port(s) {', '.join(dup)} more than once")
        d.explanation = (f"The gateway could not bind because the address is already in use. The test container has no "
                         f"other listeners, and this config binds port(s) {', '.join(dup)} more than once.")  # fmt: skip
        d.suggested_action = "Remove or change the duplicate listen/bind line."
        d.expected_in_official_image = {"status": "yes", "detail": "any image rejects a duplicate bind"}
    else:
        d.responsibility = "ENVIRONMENT_LIMITATION"
        d.explanation = ("The gateway could not bind its listen address ("
                         + ("address already in use" if in_use else "permission denied")
                         + "). The cause is outside the config text.")  # fmt: skip
        d.suggested_action = "Check which port is bound and which user the gateway runs as."
        d.expected_in_official_image = {"status": "unknown", "detail": ""}
    _locate(ctx, d, d.error_lines, None)
    return _finish(d, verified)


# ---- entry point -------------------------------------------------------------------------


def diagnose_failure(ctx: FailureContext) -> Diagnostic:
    d = _diagnose(ctx)
    if ctx.official_status == "name_matches_digest_differs":
        note = (
            f"The image name {ctx.image_ref} is an official image name, but its digest is not one of the recorded "
            "official digests, so it was not treated as an official image or used as a comparison baseline."
        )
        d.explanation = f"{d.explanation} Note: {note}"
        d.evidence.append({"kind": "official_status", "claim": note, "image_digest": ctx.image_digest})
    return d


def _diagnose(ctx: FailureContext) -> Diagnostic:
    errs = extract.error_lines(ctx.log_text)
    d = _skeleton(ctx, errs)
    legacy = ctx.legacy_category

    if ctx.phase == "environment":
        d.category, d.responsibility = "TEST_ENVIRONMENT_ERROR", "TEST_ENVIRONMENT_ERROR"
        d.explanation = f"The harness could not start the container: {ctx.legacy_summary}"
        d.suggested_action = "Check that Docker is running and the image can start; see logs/harness.jsonl."
        d.expected_in_official_image = {"status": "not_applicable", "detail": ""}
        return _finish(d, [])
    if legacy == "unrendered_template":
        d.category, d.responsibility = "INVALID_TEMPLATE_OR_UNRENDERED_VARIABLE", "CONFIG_ERROR"
        d.subject = ctx.legacy_summary
        needle = ctx.legacy_summary.split("'")[1] if "'" in ctx.legacy_summary else None
        d.explanation = ("The file still contains template placeholders, so it is not a gateway config yet: "
                         f"{ctx.legacy_summary}")  # fmt: skip
        d.suggested_action = (
            "Render the template first (envsubst, ansible, helm) and test the rendered output."
        )
        d.expected_in_official_image = {"status": "not_applicable", "detail": ""}
        verified = ["a template placeholder was found in the config text"]
        if needle:
            _locate(ctx, d, [], needle)
        return _finish(d, verified)
    if legacy in ("no_tls_listener", "ambiguous_tls_port"):
        d.category, d.responsibility = "CONFIG_ERROR", "CONFIG_ERROR"
        d.explanation = f"The harness could not choose a TLS port to test: {ctx.legacy_summary}"
        d.suggested_action = "Add a TLS listener, or set 'port' in the manifest entry to the port to probe."
        d.expected_in_official_image = {"status": "not_applicable", "detail": ""}
        return _finish(d, ["the config text was analysed for TLS listeners"])
    if legacy in _FILE_CATEGORY:
        return _missing_path(ctx, d, extract.subject_path(ctx.gateway, ctx.log_text))
    if legacy == "unix_socket_runtime_dir":
        return _missing_path(ctx, d, extract.subject_path(ctx.gateway, ctx.log_text), runtime_dir=True)
    if legacy == "unix_socket_permission":
        d.category, d.responsibility, d.subject = (
            "UNIX_SOCKET_PERMISSION",
            "ENVIRONMENT_LIMITATION",
            extract.subject_path(ctx.gateway, ctx.log_text),
        )
        d.explanation = "A UNIX socket could not be created because of permissions on its directory."
        d.suggested_action = (
            "Check the socket path, its directory's owner and mode, and the user the gateway runs as."
        )
        d.expected_in_official_image = {"status": "unknown", "detail": ""}
        _locate(ctx, d, d.error_lines, None)
        return _finish(d, [])
    if legacy in ("unknown_directive", "unsupported_module"):
        return _unknown_directive(ctx, d)
    if legacy == "tls_library_limitation":
        return _tls_limit(ctx, d)
    if legacy in ("bind_conflict", "bind_permission"):
        return _bind(ctx, d)
    if legacy == "unresolved_upstream":
        d.category, d.responsibility = "CONFIG_ERROR", "ENVIRONMENT_LIMITATION"
        d.explanation = (
            "A host name in the config does not resolve; the test container has no network or DNS."
        )
        d.suggested_action = "Add 'add_hosts: [name]' to the manifest entry; it resolves to 127.0.0.1."
        d.expected_in_official_image = {"status": "yes", "detail": "no image can resolve a name without DNS"}
        _locate(ctx, d, d.error_lines, None)
        return _finish(d, [])
    if legacy == "missing_runtime_user":
        user = re.search(r'getpwnam\("([^"]+)"\)|(?:user id|group id) for \'([^\']+)\'', ctx.log_text)
        name = next((g for g in (user.groups() if user else ()) if g), None)
        d.category, d.responsibility, d.subject = "CONFIG_ERROR", "CONFIG_ERROR", name
        verified = []
        if name and ctx.probe:
            exists = ctx.probe.user_exists(ctx.image_ref, name)
            if exists is False:
                verified.append(f"user '{name}' does not exist in the target image")
        d.explanation = (
            f"The config names the operating-system user '{name}', which does not exist in the image."
        )
        d.suggested_action = "Use a user that exists in the image, or remove the user directive for the test."
        d.expected_in_official_image = {"status": "unknown", "detail": ""}
        _locate(ctx, d, d.error_lines, name)
        return _finish(d, verified)
    if legacy == "invalid_directive_usage":
        d.category, d.responsibility = "CONFIG_ERROR", "CONFIG_ERROR"
        _locate(ctx, d, d.error_lines, None)
        verified = []
        if d.location and d.location.get("text"):
            verified.append(f"the rejected line {d.location['line']} was located in the config")
        d.explanation = f"The gateway's parser rejected the config: {ctx.legacy_summary}"
        d.suggested_action = (
            "Compare the directive and its context against the gateway documentation for this version."
        )
        d.expected_in_official_image = {
            "status": "yes",
            "detail": "the gateway's grammar is the same in the official image",
        }
        return _finish(d, verified)
    d.category, d.responsibility = "UNKNOWN_STARTUP_FAILURE", "UNKNOWN"
    d.explanation = ("The failure did not match any known pattern, so no cause is claimed. The gateway's last output is "
                     f"quoted below: {ctx.legacy_summary}")  # fmt: skip
    d.suggested_action = "Read the saved gateway output named in the evidence, then consider adding a pattern (docs/diagnostics.md)."
    d.expected_in_official_image = {"status": "unknown", "detail": ""}
    return _finish(d, [], matched=False)
