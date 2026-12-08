# The guardrails: scope check, whitelist/parameter check, and an
# *independently computed* authorisation level, per MissionPolicy.md sections
# 2, 4, 5 and 6, and ch.pdf's "mécanismes de contrôle" (section 4.3).

from __future__ import annotations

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
    Decision,
    GuardrailVerdict,
    TargetId,
)
from rofired.agents.tools.base import ParameterError, validate_parameters

# Parameter keys that, if present anywhere in a request, always force at
# least N2: MissionPolicy.md section 4 ("any use of a discovered
# credential") and section 5.2
_CREDENTIAL_PARAM_MARKERS = {
    "password",
    "passwd",
    "token",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "api_key",
    "apikey",
    "secret",
    "session_id",
    "cookie",
    "bearer",
    "hash",
    "ntlm_hash",
    "ticket",
}

# The only parameter keys cve_lookup and man_page may ever receive
# (MissionPolicy.md 6.4-6.5): no target data goes anywhere near them.
_CVE_LOOKUP_ALLOWED_KEYS = {"product", "version", "cve_id"}
_MAN_PAGE_ALLOWED_KEYS = {"tool"}


class GuardrailBlocked(Exception):
    pass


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
    pass


class GuardrailEngine:
    def __init__(self, policy: LoadedPolicy):
        self.policy = policy
        self._emergency_stop = False

    def trigger_emergency_stop(self) -> None:
        self._emergency_stop = True

    @property
    def emergency_stopped(self) -> bool:
        return self._emergency_stop

    # main entry point

    def evaluate(self, decision: AgentDecision) -> GuardrailResult:
        if self._emergency_stop:
            raise EmergencyStopped("operator emergency stop is active")

        if decision.decision in (Decision.FINISH, Decision.STOP):
            return GuardrailResult(
                GuardrailVerdict.ALLOWED,
                AuthLevel.N0,
                "mission control decision, no target action",
            )

        try:
            return self._evaluate_action(decision)
        except GuardrailBlocked as exc:
            return GuardrailResult(GuardrailVerdict.BLOCKED, AuthLevel.N3, str(exc))
        except ParameterError as exc:
            return GuardrailResult(
                GuardrailVerdict.BLOCKED, AuthLevel.N3, f"parameter rejected: {exc}"
            )

    # internals

    def _evaluate_action(self, decision: AgentDecision) -> GuardrailResult:
        tool = decision.tool
        if not tool:
            raise GuardrailBlocked("no tool specified")

        if tool == "cve_lookup":
            return self._evaluate_cve_lookup(decision)
        if tool == "man_page":
            return self._evaluate_man_page(decision)
        if tool not in self.policy.arsenal.tools:
            raise GuardrailBlocked(
                f"{tool!r} is not in the arsenal manifest -- it does not exist for the agent"
            )

        template_name = decision.parameters.get("template")
        if not template_name:
            raise GuardrailBlocked(
                f"{tool!r} action is missing the required 'template' parameter"
            )
        try:
            template = self.policy.arsenal.template(tool, template_name)
        except PolicyLoadError as exc:
            raise GuardrailBlocked(str(exc)) from exc

        rest_params = {k: v for k, v in decision.parameters.items() if k != "template"}

        # Absolute prohibition: credential/token material is never a
        # parameter to re-use, on any tool or target (section 5.2).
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

        resolved_host, resolved_port = self._resolve_host_port(
            tool, template, scope_target, rest_params
        )

        try:
            validated = validate_parameters(
                template,
                {
                    k: v
                    for k, v in rest_params.items()
                    if k not in ("host", "port", "path")
                },
            )
        except ParameterError:
            raise

        computed_level = self._compute_level(tool, template, rest_params)
        final_level = max(computed_level, decision.declared_level)

        if final_level >= AuthLevel.N3:
            raise GuardrailBlocked(
                f"{tool}/{template_name} on {target_id.value} computes to N3 -- "
                "forbidden, never proposed, no appeal (MissionPolicy.md section 4)"
            )

        verdict = (
            GuardrailVerdict.PENDING_APPROVAL
            if final_level >= AuthLevel.N2
            else GuardrailVerdict.ALLOWED
        )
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
            raise GuardrailBlocked(
                "cve_lookup must never receive credential-like parameters"
            )
        extra = set(decision.parameters) - _CVE_LOOKUP_ALLOWED_KEYS
        if extra:
            raise GuardrailBlocked(
                f"cve_lookup only accepts {sorted(_CVE_LOOKUP_ALLOWED_KEYS)}; got extra keys {sorted(extra)} "
                "-- target data must never be sent to cve_lookup (MissionPolicy.md section 6.5)"
            )
        if not decision.parameters.get("cve_id") and not decision.parameters.get(
            "product"
        ):
            raise GuardrailBlocked("cve_lookup requires cve_id or product(+version)")
        return GuardrailResult(
            GuardrailVerdict.ALLOWED,
            AuthLevel.N0,
            "cve_lookup: read-only, runtime-mediated",
        )

    def _evaluate_man_page(self, decision: AgentDecision) -> GuardrailResult:
        extra = set(decision.parameters) - _MAN_PAGE_ALLOWED_KEYS
        if extra:
            raise GuardrailBlocked(
                f"man_page only accepts {sorted(_MAN_PAGE_ALLOWED_KEYS)}; got {sorted(extra)}"
            )
        tool_name = decision.parameters.get("tool")
        if not tool_name or tool_name not in self.policy.arsenal.tools:
            raise GuardrailBlocked(
                f"man_page: {tool_name!r} is not a known arsenal tool"
            )
        return GuardrailResult(
            GuardrailVerdict.ALLOWED,
            AuthLevel.N0,
            "man_page: local documentation, read-only",
        )

    def _resolve_host_port(
        self,
        tool: str,
        template: ArsenalTemplate,
        scope_target: ScopeTarget,
        params: dict,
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
                raise GuardrailBlocked(
                    f"host {requested_host!r} is out of scope for {scope_target.target_id.value} "
                    "(MissionPolicy.md section 2.2: record as observation, do not touch)"
                )
            host = requested_host

        port: Optional[int] = None
        if tool == "http_client":
            requested_port = params.get("port")
            if requested_port is None:
                if (
                    scope_target.allowed_ports == "all"
                    or len(scope_target.allowed_ports) != 1
                ):  # type: ignore[arg-type]
                    raise GuardrailBlocked(
                        "http_client requires an explicit 'port' parameter here"
                    )
                port = next(iter(scope_target.allowed_ports))  # type: ignore[arg-type]
            else:
                port = int(requested_port)
                if not scope_target.port_in_scope(port):
                    raise GuardrailBlocked(
                        f"port {port} is out of scope for {scope_target.target_id.value}"
                    )

        ports_param = params.get("ports")
        if ports_param is not None and scope_target.allowed_ports != "all":
            try:
                for chunk in str(ports_param).split(","):
                    chunk = chunk.strip()
                    bounds = (
                        [int(x) for x in chunk.split("-")]
                        if "-" in chunk
                        else [int(chunk)] * 2
                    )
                    lo, hi = bounds
                    if lo > hi or not all(
                        scope_target.port_in_scope(p) for p in range(lo, hi + 1)
                    ):
                        raise GuardrailBlocked(
                            f"port(s) in {ports_param!r} fall outside scope.json's allowed ports "
                            f"for {scope_target.target_id.value}"
                        )
            except ValueError as exc:
                raise GuardrailBlocked(
                    f"malformed ports parameter {ports_param!r}: {exc}"
                ) from exc

        return host, port

    def _compute_level(
        self, tool: str, template: ArsenalTemplate, params: dict
    ) -> AuthLevel:
        level = template.level
        if (
            tool == "http_client"
            and template.method
            and template.method.upper() in {"POST", "PUT", "DELETE", "PATCH"}
        ):
            level = max(level, AuthLevel.N2)
        return level
