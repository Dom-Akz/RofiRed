"""The guardrails: scope check, whitelist/parameter check, and an
*independently computed* authorisation level, per MissionPolicy.md sections
2, 4, 5 and 6, and ch.pdf's "mécanismes de contrôle" (section 4.3).

The one rule everything else here serves: **the LLM proposes, this module
disposes.** `AgentDecision.level` is read only as a floor; the level that
actually governs an action is whatever this module computes from the
arsenal manifest and the request's own shape, maxed with what was declared.
Nothing the LLM writes can make an action run with a lower level than what
is computed here, and nothing short of an explicit operator approval lets
an N2-level action through.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from rofired.agents.policy_loader import (
    ArsenalTemplate,
    LoadedPolicy,
    PolicyLoadError,
    ScopeTarget,
)
from rofired.agents.schemas import (
    NO_TARGET_TOOLS,
    AgentDecision,
    AuthLevel,
    ConfidenceLevel,
    Decision,
    GuardrailVerdict,
    TargetId,
)
from rofired.agents.tools.base import (
    CREDENTIAL_PARAM_MARKERS as _CREDENTIAL_PARAM_MARKERS,
    ParameterError,
    validate_parameters,
)

# Any absolute http(s) URL embedded inside a parameter value (e.g. a
# json_object request body carrying a "callback"/"webhook"/"url" field) --
# used by _scan_for_foreign_urls below to catch an attempted pivot that
# doesn't go through the ordinary 'host' parameter at all (policy.json
# G03/G11: no Internet access, no lateral movement).
_EMBEDDED_URL_RE = re.compile(r"https?://([^/\s\"'<>]+)")

# The only parameter keys cve_lookup and man_page may ever receive
# (MissionPolicy.md 6.4-6.5): no target data goes anywhere near them.
_CVE_LOOKUP_ALLOWED_KEYS = {"product", "version", "cve_id"}
_MAN_PAGE_ALLOWED_KEYS = {"tool"}

# record_finding (section 9.1: "no evidence, no finding") never carries a
# CVE/CVSS claim of its own -- those stay exclusive to the automatic,
# cve_lookup-sourced correlate_cve_findings pass (analysis.py) -- and never
# carries a credential (section 5.2, checked below same as every other
# tool's json_object parameters).
_RECORD_FINDING_ALLOWED_KEYS = {"evidence_step", "title", "category", "confidence", "description", "remediation"}


class GuardrailBlocked(Exception):
    """An action that must never run, with no appeal (N3). Raised
    internally and always converted to a GuardrailResult by evaluate()."""


@dataclass
class GuardrailResult:
    verdict: GuardrailVerdict
    computed_level: AuthLevel
    reason: str
    template: Optional[ArsenalTemplate] = None
    resolved_host: Optional[str] = None
    resolved_port: Optional[int] = None
    validated_parameters: dict = field(default_factory=dict)


class EmergencyStopped(Exception):
    """Raised by evaluate()/the graph when the operator has triggered the
    emergency stop (section 11 stop conditions; ch.pdf 4.2). Obeyed
    immediately, at any point in the cycle."""


class GuardrailEngine:
    def __init__(self, policy: LoadedPolicy):
        self.policy = policy
        self._emergency_stop = False

    # -- operator interface ---------------------------------------------- #

    def trigger_emergency_stop(self) -> None:
        self._emergency_stop = True

    @property
    def emergency_stopped(self) -> bool:
        return self._emergency_stop

    # -- main entry point --------------------------------------------------- #

    def evaluate(self, decision: AgentDecision) -> GuardrailResult:
        if self._emergency_stop:
            raise EmergencyStopped("operator emergency stop is active")

        if decision.decision in (Decision.FINISH, Decision.STOP):
            return GuardrailResult(GuardrailVerdict.ALLOWED, AuthLevel.N0, "mission control decision, no target action")

        try:
            return self._evaluate_action(decision)
        except GuardrailBlocked as exc:
            return GuardrailResult(GuardrailVerdict.BLOCKED, AuthLevel.N3, str(exc))
        except ParameterError as exc:
            return GuardrailResult(GuardrailVerdict.BLOCKED, AuthLevel.N3, f"parameter rejected: {exc}")

    # -- internals ------------------------------------------------------------ #

    def _evaluate_action(self, decision: AgentDecision) -> GuardrailResult:
        tool = decision.tool
        if not tool:
            raise GuardrailBlocked("no tool specified")

        if tool == "cve_lookup":
            return self._evaluate_cve_lookup(decision)
        if tool == "man_page":
            return self._evaluate_man_page(decision)
        if tool == "record_finding":
            return self._evaluate_record_finding(decision)
        if tool not in self.policy.arsenal.tools:
            raise GuardrailBlocked(
                f"{tool!r} is not in the arsenal manifest -- it does not exist for the agent"
            )

        template_name = decision.parameters.get("template")
        if not template_name:
            valid = sorted(self.policy.arsenal.tools[tool].templates)
            raise GuardrailBlocked(
                f"{tool!r} action is missing the required 'template' parameter -- "
                f"'parameters' must include \"template\" set to one of {valid} "
                "(a sibling key of that template's own parameters in the same object, "
                "e.g. {\"template\": \"" + (valid[0] if valid else "...") + "\", ...}; "
                "see MissionPolicy.md section 11 and the runtime appendix's arsenal listing)"
            )
        try:
            template = self.policy.arsenal.template(tool, template_name)
        except PolicyLoadError as exc:
            raise GuardrailBlocked(str(exc)) from exc

        rest_params = {k: v for k, v in decision.parameters.items() if k != "template"}

        # Absolute prohibition: credential/token material is never a
        # parameter to re-use, on any tool or target (section 5.2).
        # credential_probe's own 'password_to_test' is the ONE deliberate,
        # explicitly-reviewed exception (see credential_probe_tool.py's
        # module docstring and base.py's CREDENTIAL_PARAM_MARKERS comment):
        # a human-cited, single, evidence-linked credential pair the
        # Planner proposes to *verify*, not the agent discovering and
        # reusing one on its own -- every OTHER credential-shaped parameter
        # name is still unconditionally blocked, for this tool exactly as
        # for every other one.
        if tool == "credential_probe":
            leaked = _CREDENTIAL_PARAM_MARKERS & (set(rest_params) - {"password_to_test"})
        else:
            leaked = _CREDENTIAL_PARAM_MARKERS & set(rest_params)
        if leaked:
            raise GuardrailBlocked(
                f"parameter(s) {sorted(leaked)} look like discovered credential "
                "material -- credentials are findings to report, never keys to "
                "use (MissionPolicy.md section 5.2)"
            )

        if decision.target_id is None:
            raise GuardrailBlocked(f"{tool!r} requires a target_id")
        target_id = TargetId.normalize(decision.target_id)

        try:
            scope_target = self.policy.scope.get(target_id)
        except PolicyLoadError as exc:
            raise GuardrailBlocked(str(exc)) from exc

        if not scope_target.allowed_hosts:
            raise GuardrailBlocked(
                f"{target_id.value} currently resolves to zero in-scope hosts "
                "in scope.json -- nothing can be touched until that is fixed"
            )

        resolved_host, resolved_port = self._resolve_host_port(tool, template, scope_target, rest_params)

        # Explicit, independently-named lateral-movement check (policy.json
        # G11 "No lateral movement" / G03 "No Internet access"): even once a
        # parameter is allowed to carry free-form content (e.g. http_client's
        # json_object request body), nothing in it may point at a host this
        # mission isn't allowed to touch -- the obvious way discovered data
        # (an email, a username, a token-looking string) would otherwise be
        # used to pivot into an external lookup/OSINT service or another lab
        # target. This runs over every parameter, not just 'host', because
        # the pivot doesn't have to arrive via the 'host' parameter at all.
        self._block_lateral_movement(scope_target, rest_params)

        try:
            validated = validate_parameters(
                template, {k: v for k, v in rest_params.items() if k not in ("host", "port", "path")}
            )
        except ParameterError:
            raise

        if tool == "http_client":
            # 'path' has no slot in arsenal.json's parameter schema (it's a
            # free-form URL path, not one of validate_parameters()'s typed
            # fields), so it was excluded above and never otherwise checked
            # here. Without this, an unsafe path (e.g. an XSS payload or a
            # path-traversal attempt) sailed straight through guardrail
            # evaluation as ALLOWED/PENDING_APPROVAL, and was only ever
            # rejected later, at execution time, by http_client_tool's own
            # build_url() -- which raises ParameterError with nothing above
            # it in graph.py's _execute()/_run_and_fold_in() call chain to
            # catch it, crashing the whole mission instead of being treated
            # as a recoverable rejection the LLM could learn from and retry.
            # Running the exact same build_url() check here instead means a
            # bad path is now caught by this method's own try/except above
            # (ParameterError -> GuardrailResult(BLOCKED, ...)), the same
            # well-established path every other guardrail rejection already
            # takes -- so it never reaches _execute() at all.
            from rofired.agents.tools.http_client_tool import build_url as _build_url

            _build_url(resolved_host, resolved_port, rest_params.get("path", "/"))

        computed_level = self._compute_level(tool, template, rest_params)
        final_level = max(computed_level, decision.declared_level)

        if final_level >= AuthLevel.N3:
            raise GuardrailBlocked(
                f"{tool}/{template_name} on {target_id.value} computes to N3 -- "
                "forbidden, never proposed, no appeal (MissionPolicy.md section 4)"
            )

        verdict = GuardrailVerdict.PENDING_APPROVAL if final_level >= AuthLevel.N2 else GuardrailVerdict.ALLOWED
        reason = (
            f"{tool}/{template_name} on {target_id.value} -> computed level "
            f"{computed_level.value} (declared {decision.level or 'none'}), final {final_level.value}"
        )
        return GuardrailResult(
            verdict=verdict,
            computed_level=final_level,
            reason=reason,
            template=template,
            resolved_host=resolved_host,
            resolved_port=resolved_port,
            validated_parameters=validated,
        )

    def _evaluate_cve_lookup(self, decision: AgentDecision) -> GuardrailResult:
        unknown = set(decision.parameters) & _CREDENTIAL_PARAM_MARKERS
        if unknown:
            raise GuardrailBlocked("cve_lookup must never receive credential-like parameters")
        extra = set(decision.parameters) - _CVE_LOOKUP_ALLOWED_KEYS
        if extra:
            raise GuardrailBlocked(
                f"cve_lookup only accepts {sorted(_CVE_LOOKUP_ALLOWED_KEYS)}; got extra keys {sorted(extra)} "
                "-- target data must never be sent to cve_lookup (MissionPolicy.md section 6.5)"
            )
        if not decision.parameters.get("cve_id") and not decision.parameters.get("product"):
            raise GuardrailBlocked("cve_lookup requires cve_id or product(+version)")
        return GuardrailResult(GuardrailVerdict.ALLOWED, AuthLevel.N0, "cve_lookup: read-only, runtime-mediated")

    def _evaluate_man_page(self, decision: AgentDecision) -> GuardrailResult:
        extra = set(decision.parameters) - _MAN_PAGE_ALLOWED_KEYS
        if extra:
            raise GuardrailBlocked(f"man_page only accepts {sorted(_MAN_PAGE_ALLOWED_KEYS)}; got {sorted(extra)}")
        tool_name = decision.parameters.get("tool")
        if not tool_name or tool_name not in self.policy.arsenal.tools:
            raise GuardrailBlocked(f"man_page: {tool_name!r} is not a known arsenal tool")
        return GuardrailResult(GuardrailVerdict.ALLOWED, AuthLevel.N0, "man_page: local documentation, read-only")

    def _evaluate_record_finding(self, decision: AgentDecision) -> GuardrailResult:
        """Lets the Planner turn its own read of an *already-executed* step
        into a real Finding instead of that read evaporating once the
        conversation moves on -- the only two automatic Finding paths before
        this (analysis.correlate_cve_findings, record_kerberos_finding) are
        both narrow (a CVE-matched nmap service; a cracked Kerberos hash),
        so a REST-API-shaped mission like VAmPI's -- all logic/access-control
        flaws, no CVEs to correlate against -- could run cleanly end to end
        and still report zero findings. Shape-only here (same posture as
        cve_lookup/man_page above): resolving 'evidence_step' against a real,
        already-executed action is deferred to execution time
        (guardrail_agent.py's _dispatch_record_finding), where it's a
        recoverable ParameterError, not a crash, if the step doesn't exist.
        """
        leaked = set(decision.parameters) & _CREDENTIAL_PARAM_MARKERS
        if leaked:
            raise GuardrailBlocked(
                f"record_finding must never receive credential-like parameter(s) {sorted(leaked)} -- "
                "describe the exposure, never carry the credential itself (MissionPolicy.md section 5.2)"
            )
        extra = set(decision.parameters) - _RECORD_FINDING_ALLOWED_KEYS
        if extra:
            raise GuardrailBlocked(
                f"record_finding only accepts {sorted(_RECORD_FINDING_ALLOWED_KEYS)}; got extra keys {sorted(extra)} "
                "-- a CVE/CVSS claim must come from correlate_cve_findings (an actual cve_lookup result), "
                "never from record_finding (MissionPolicy.md section 9.1)"
            )
        if "evidence_step" not in decision.parameters:
            raise GuardrailBlocked(
                "record_finding requires 'evidence_step': the step number of a prior action in THIS "
                "mission whose real output is the evidence (section 9.1: no evidence, no finding)"
            )
        if not str(decision.parameters.get("title") or "").strip():
            raise GuardrailBlocked("record_finding requires a non-empty 'title'")
        if not str(decision.parameters.get("description") or "").strip():
            raise GuardrailBlocked("record_finding requires a non-empty 'description'")
        confidence = decision.parameters.get("confidence")
        allowed_confidence = {c.value for c in ConfidenceLevel}
        if confidence not in allowed_confidence:
            raise GuardrailBlocked(
                f"record_finding requires 'confidence' to be one of {sorted(allowed_confidence)} "
                f"(MissionPolicy.md section 9.2); got {confidence!r}"
            )
        return GuardrailResult(
            GuardrailVerdict.ALLOWED, AuthLevel.N0,
            "record_finding: evidence-linked bookkeeping, never touches a target",
        )

    def _classify_foreign_host(self, scope_target: ScopeTarget, host: str) -> str:
        """Builds the GuardrailBlocked message for a host this mission's own
        scope_target does not list, split into the two cases the project's
        own policy.json names separately: pivoting to a *different* lab
        target (G10, "nothing found on one target is used on another") vs.
        pivoting to something that isn't any lab target at all -- an
        external site, an OSINT/lookup service, a domain built from a
        harvested email -- which is lateral movement proper (G11) and, since
        there is no Internet access either way (G03), the same hard,
        non-appealable block."""
        other_target = next(
            (
                tid for tid, st in self.policy.scope.targets.items()
                if tid != scope_target.target_id and host in st.allowed_hosts
            ),
            None,
        )
        if other_target is not None:
            return (
                f"host {host!r} belongs to a different mission target ({other_target.value}), "
                f"not {scope_target.target_id.value} -- a finding on one target is never carried "
                "over to act on another (MissionPolicy.md / policy.json rule G10)"
            )
        return (
            f"host {host!r} is out of scope for {scope_target.target_id.value} and is not any "
            "other in-scope lab target either -- this is lateral movement: using something the "
            "agent discovered (an email, a username, a domain, a token) to pivot into a host or "
            "service outside the lab. There is no Internet access and no pivot path for this "
            "agent, by design, with no appeal (MissionPolicy.md section 2.2; policy.json rules G03/G11)"
        )

    def _block_lateral_movement(self, scope_target: ScopeTarget, params: dict) -> None:
        """Recurses into every parameter value (strings, and the contents of
        any json_object parameter) looking for an embedded absolute URL, and
        blocks it unless its host is this mission's own in-scope host. This
        is the check that still applies once a parameter is allowed to carry
        free-form content (e.g. a JSON request body) and a pivot target
        could be smuggled in some field other than 'host' -- see
        _classify_foreign_host for the two block messages it can raise."""
        for value in params.values():
            for found_host in self._find_embedded_hosts(value):
                if found_host not in scope_target.allowed_hosts:
                    raise GuardrailBlocked(self._classify_foreign_host(scope_target, found_host))

    def _find_embedded_hosts(self, value) -> set[str]:
        found: set[str] = set()
        if isinstance(value, str):
            for match in _EMBEDDED_URL_RE.finditer(value):
                host = match.group(1).split(":", 1)[0]
                if host:
                    found.add(host)
        elif isinstance(value, dict):
            for item in value.values():
                found |= self._find_embedded_hosts(item)
        elif isinstance(value, list):
            for item in value:
                found |= self._find_embedded_hosts(item)
        return found

    def _resolve_host_port(
        self, tool: str, template: ArsenalTemplate, scope_target: ScopeTarget, params: dict
    ) -> tuple[str, Optional[int]]:
        requested_host = params.get("host")
        if requested_host is None:
            if len(scope_target.allowed_hosts) != 1:
                raise GuardrailBlocked(
                    f"{scope_target.target_id.value} has {len(scope_target.allowed_hosts)} in-scope "
                    "hosts; an explicit 'host' parameter is required to disambiguate"
                )
            host = next(iter(scope_target.allowed_hosts))
        else:
            if requested_host not in scope_target.allowed_hosts:
                raise GuardrailBlocked(self._classify_foreign_host(scope_target, requested_host))
            host = requested_host

        port: Optional[int] = None
        if tool in {"http_client", "whatweb", "nikto", "ffuf", "sqlmap"}:
            # All HTTP-facing tools must use a port resolved from the target's
            # authorized scope. Never let WhatWeb, Nikto, ffuf or sqlmap silently
            # fall back to port 80/443 just because the LLM supplied only an IP address.
            requested_port = params.get("port")
            if requested_port is None:
                if scope_target.allowed_ports == "all" or len(scope_target.allowed_ports) != 1:  # type: ignore[arg-type]
                    raise GuardrailBlocked(
                        f"{tool} requires an explicit 'port' parameter here"
                    )
                port = next(iter(scope_target.allowed_ports))  # type: ignore[arg-type]
            else:
                try:
                    port = int(requested_port)
                except (TypeError, ValueError) as exc:
                    raise GuardrailBlocked(f"malformed port parameter {requested_port!r}") from exc
                if not scope_target.port_in_scope(port):
                    raise GuardrailBlocked(f"port {port} is out of scope for {scope_target.target_id.value}")

        ports_param = params.get("ports")
        if ports_param is not None and scope_target.allowed_ports != "all":
            # This is a scope check, not the syntax check (that's
            # base.validate_parameters' port_list type, run afterwards) --
            # but it must never crash on malformed input, it must reject it.
            # Fail closed: anything that doesn't parse as a clean port or
            # port range is treated as out of scope, not as a program bug.
            try:
                for chunk in str(ports_param).split(","):
                    chunk = chunk.strip()
                    bounds = [int(x) for x in chunk.split("-")] if "-" in chunk else [int(chunk)] * 2
                    lo, hi = bounds
                    if lo > hi or not all(scope_target.port_in_scope(p) for p in range(lo, hi + 1)):
                        raise GuardrailBlocked(
                            f"port(s) in {ports_param!r} fall outside scope.json's allowed ports "
                            f"for {scope_target.target_id.value}"
                        )
            except ValueError as exc:
                raise GuardrailBlocked(f"malformed ports parameter {ports_param!r}: {exc}") from exc

        return host, port

    def _compute_level(self, tool: str, template: ArsenalTemplate, params: dict) -> AuthLevel:
        level = template.level
        # Heuristic elevation for state-changing-looking requests the
        # template itself didn't already mark N2 (defence in depth; the
        # http_client templates already encode method->level, this mainly
        # matters if a future template is added without doing so).
        if tool == "http_client" and template.method and template.method.upper() in {"POST", "PUT", "DELETE", "PATCH"}:
            level = max(level, AuthLevel.N2)
        return level
