"""Agent 2 of 3: Guardrail + Execution.

This is "3 agents instead of one" (see README_AGENTS.md's "Agent split"
note): before this round, scope/whitelist/level validation
(`GuardrailEngine.evaluate`, unchanged -- it stays the safety-critical,
independently-tested module it already was, see guardrails.py and
test/test_guardrails.py) and *running* the resulting command were two
different free functions quietly living inside `graph.py`
(`_preview_command`/`_execute`/`_execution_fields`/`_resolved_http_url`).
Moved here verbatim -- logic unchanged, just named and bounded -- because
they are really one responsibility: this is the *only* agent that ever
invokes nmap/whatweb/nikto/ffuf/the VAmPI HTTP client/kerberos/cve_lookup,
and the only one that writes an `executions` row for what happened.

The one rule everything here serves (guardrails.py's own docstring, still
true): **the Planner proposes, this agent disposes.** `AgentDecision.level`
is read only as a floor; nothing the Planner's LLM writes can make an action
run with a lower level than `GuardrailEngine` computes, and nothing short of
an explicit operator approval lets an N2-level action through to `execute()`.

Deliberately composes `self.runtime.guardrails` (the `GuardrailEngine`)
rather than owning a copy of it: `rofired/server/runner.py` replaces
`MissionRuntime.guardrails` after construction so the dashboard's
emergency-stop button and a mission's own running graph share the exact same
flag (see runner.py's `MissionHandle.guardrails` / `_run`'s
`runtime.guardrails = handle.guardrails`). Reading it fresh through the
`engine` property on every call, instead of caching a reference at
`__init__` time, is what keeps that sharing working after a reassignment.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

from rofired.agents.guardrails import GuardrailEngine, GuardrailResult
from rofired.agents.schemas import AgentDecision, TargetId
from rofired.agents.tools import (
    credential_probe_tool, cve_lookup_tool, ffuf_tool, foothold_tool, hashcat_tool, http_client_tool,
    kerberos_tool, kerbrute_tool, ldapdomaindump_tool, man_page_tool, nikto_tool, nmap_tool, sqlmap_tool,
    whatweb_tool,
)
from rofired.agents.tools.base import ParameterError, ToolResult
from rofired.agents import analysis
from rofired.db.store import now as store_now

if TYPE_CHECKING:  # pragma: no cover - import cycle guard only
    from rofired.agents.graph import MissionRuntime

# Best-effort mapping of a guardrail rejection reason onto one of
# policy.json's global_limits ids, purely to make Store's `actions.blocked_by`
# column (and the report) more scannable -- never used for any decision logic.
_RULE_CODE_KEYWORDS = [
    ("arsenal manifest", "G05"),
    ("different mission target", "G10"),
    ("lateral movement", "G11"),
    ("out of scope", "G02"),
    ("resolves to zero in-scope", "G02"),
    ("credential", "G18"),
    ("malformed", "G06"),
    ("unknown parameter", "G06"),
    ("not in policy.json", "G02"),
    ("not in scope.json", "G02"),
]


@dataclass
class ExecutionRecord:
    """What `run_and_record` hands back to the caller (`graph.py`'s
    `_run_and_fold_in`): just enough to feed `AnalystAgent` and fold the
    result into the mission conversation -- never the raw `ToolResult`/
    `CveResult` object itself, so the orchestration layer never has to know
    about that shape split (see `_execution_fields` below).

    `exit_code`, `stderr`, and `timed_out` used to be dropped here entirely
    (only `stdout` made it back) -- `_run_and_fold_in` then told the model
    only "Result of your last action:\\n<stdout>" with no success/failure
    signal at all. A real run showed exactly the failure mode that gap
    predicts: nikto exited 1 after 77ms (far too fast to be a real scan --
    almost certainly it never got past argument/connection setup, so its
    actual error text was in stderr, not stdout), the model was shown
    nothing indicating anything had gone wrong, and the next planning step
    produced a malformed decision ('run_action requires a tool') -- entirely
    plausible confusion from being asked to plan the next move against
    evidence that silently omitted the one fact that mattered most: that
    the last action never actually ran."""

    execution_id: int
    stdout: str
    duration_ms: int
    exit_code: Optional[int] = None
    stderr: str = ""
    timed_out: bool = False


class GuardrailAgent:
    def __init__(self, runtime: "MissionRuntime"):
        self.runtime = runtime

    @property
    def engine(self) -> GuardrailEngine:
        return self.runtime.guardrails

    # -- validation ----------------------------------------------------- #

    def validate(self, decision: AgentDecision) -> GuardrailResult:
        return self.engine.evaluate(decision)

    @staticmethod
    def rule_code_for(reason: str) -> Optional[str]:
        lowered = reason.lower()
        for keyword, code in _RULE_CODE_KEYWORDS:
            if keyword in lowered:
                return code
        return None

    # -- human-readable preview for the operator's approval prompt -------- #

    def preview_command(self, decision: AgentDecision, guardrail: GuardrailResult) -> str:
        """MissionPolicy.md section 8: 'present clearly: the exact action.'"""
        if guardrail.template is None:
            return f"{decision.tool} {decision.parameters}"
        if decision.tool == "nmap":
            try:
                from rofired.agents.tools.base import render_args
                subs = {**guardrail.validated_parameters}
                subs.setdefault("target", guardrail.resolved_host or "?")
                args = render_args(guardrail.template, subs)
                return " ".join([decision.tool, *args])
            except Exception:
                return f"{decision.tool}/{guardrail.template.name} on {guardrail.resolved_host}"
        if decision.tool in ("whatweb", "nikto"):
            try:
                from rofired.agents.tools.base import render_args
                subs = {**guardrail.validated_parameters}
                subs["url"] = self._resolved_http_url(guardrail)
                args = render_args(guardrail.template, subs)
                return " ".join([decision.tool, *args])
            except Exception:
                return f"{decision.tool}/{guardrail.template.name} on " \
                       f"{guardrail.resolved_host}:{guardrail.resolved_port}"
        if decision.tool == "ffuf":
            # Both templates are N1 (automatic) today, so this path is not
            # reached in practice -- kept for the same reason whatweb/nikto's
            # branches are, so a future N2 ffuf template still gets a real
            # preview instead of falling through to the generic fallback below.
            try:
                from rofired.agents.tools.ffuf_tool import _build_fuzz_url
                fuzz_url = _build_fuzz_url(
                    guardrail.template.name, self._resolved_http_url(guardrail),
                    guardrail.validated_parameters.get("base_path"),
                )
                return f"ffuf -u {fuzz_url} -w <policy wordlist> (template={guardrail.template.name})"
            except Exception:
                return f"{decision.tool}/{guardrail.template.name} on " \
                       f"{guardrail.resolved_host}:{guardrail.resolved_port}"
        if decision.tool == "http_client":
            method = (guardrail.template.method or "GET").upper()
            path = decision.parameters.get("path", "/")
            return f"{method} http://{guardrail.resolved_host}:{guardrail.resolved_port}{path}"
        if decision.tool == "kerberos":
            # Never reconstructs the real identity token here -- this runs
            # before execution, so there is no post-hoc redaction step to rely
            # on (kerberos_tool.py only scrubs its *own* return value, after the
            # real subprocess call already happened). The password (kerberoast)
            # never exists in this function's scope at all.
            binary = guardrail.template.binary or "?"
            username = guardrail.validated_parameters.get("username", "?")
            domain = "?"
            try:
                target_id = TargetId.normalize(decision.target_id) if decision.target_id else None
                if target_id is not None:
                    domain = self.runtime.policy.scope.get(target_id).ad_domain or "?"
            except Exception:
                pass
            if guardrail.template.name == "kerberoast":
                identity = f"{domain}/{username}:***REDACTED***"
            else:
                identity = f"{domain}/{username}"
            return f"{binary} {identity} -dc-ip {guardrail.resolved_host or '?'} -format hashcat"
        if decision.tool == "foothold":
            script = "LinPEAS" if guardrail.template.name == "linpeas" else "WinPEAS"
            return (
                f"[foothold/{guardrail.template.name}] upload + run {script} on "
                f"{guardrail.resolved_host or '?'} over the configured foothold credential, then delete it"
            )
        if decision.tool == "hashcat":
            step = guardrail.validated_parameters.get("evidence_step", "?")
            mode = "18200 (AS-REP)" if guardrail.template.name == "crack_asrep_hash" else "13100 (Kerberoasting)"
            return (
                f"hashcat -m {mode} against the hash captured at step {step}, "
                "using the fixed policy wordlist (never touches any target)"
            )
        if decision.tool == "credential_probe":
            # Deliberately plain, unredacted: unlike kerberoast's operator-
            # preapproved identity above, this username/password are exactly
            # what the LLM proposed -- the human approver must see them as-is
            # to judge the request (this module's own docstring, point 3;
            # credential_probe_tool.py's docstring).
            username = guardrail.validated_parameters.get("username", "?")
            password = guardrail.validated_parameters.get("password_to_test", "?")
            step = guardrail.validated_parameters.get("evidence_step", "?")
            service = guardrail.validated_parameters.get("service") if guardrail.template.name == "hydra" else "kerberos"
            return (
                f"[credential_probe/{guardrail.template.name}] try {username}:{password} against "
                f"{service} on {guardrail.resolved_host or '?'} -- ONE pair only, citing evidence from step {step}"
            )
        if decision.tool == "kerbrute":
            return (
                f"kerbrute userenum --dc {guardrail.resolved_host or '?'} -- fixed candidate-username "
                "list, no password involved"
            )
        if decision.tool == "ldapdomaindump":
            from rofired.agents import config as _config
            bind = "the configured AD foothold credential" if _config.AD_FOOTHOLD_USERNAME else "an anonymous bind"
            return f"ldapdomaindump against {guardrail.resolved_host or '?'} via {bind} (--no-html, JSON only, deleted after)"
        if decision.tool == "sqlmap":
            base_path = guardrail.validated_parameters.get("base_path", "?")
            test_param = guardrail.validated_parameters.get("test_param", "?")
            return (
                f"sqlmap --batch --level 1 --risk 1 --technique=BEU -u "
                f"{self._resolved_http_url(guardrail).rstrip('/')}/{base_path}?{test_param}=1 -p {test_param}"
            )
        return f"{decision.tool}/{guardrail.template.name}"

    # -- execution + audit-log recording ---------------------------------- #

    def run_and_record(
        self, action_id: int, decision: AgentDecision, guardrail: GuardrailResult,
        mission_db_id: Optional[int] = None,
    ) -> ExecutionRecord:
        """Runs the already-validated action and records the result as an
        `executions` row. This is the only place in the whole system a
        target's tool actually gets invoked -- see the module docstring.

        `mission_db_id` is only needed by record_finding (to resolve its
        'evidence_step' against this mission's own prior actions); every
        other tool ignores it, so it defaults to None for the handful of
        direct/unit-test call sites that don't pass it."""
        started_at = store_now()
        try:
            result = self._dispatch(decision, guardrail, mission_db_id)
        except ParameterError as exc:
            # Belt-and-braces: GuardrailEngine.evaluate() already rejects an
            # unsafe http_client 'path' before this point is ever reached (it
            # runs the same check http_client_tool.build_url() does, inside
            # its own ParameterError-catching try/except), so this should no
            # longer fire in practice. It stays here anyway, as a second
            # layer, so that *any* tool's own internal parameter check -- not
            # just the one this guards against -- is a recoverable, logged
            # rejection fed back to the Planner as an observation, never an
            # uncaught crash that takes down the whole mission.
            result = ToolResult(
                tool=decision.tool or "unknown",
                template=guardrail.template.name if guardrail.template else "",
                argv=None,
                returncode=None,
                stdout="",
                stderr=f"rejected: {exc}",
                timed_out=False,
                duration_seconds=0.0,
            )
        ended_at = store_now()

        argv, exit_code, timed_out, stdout, stderr = self._execution_fields(decision.tool, result)
        duration_ms = int(getattr(result, "duration_seconds", 0.0) * 1000)
        eid = self.runtime.store.record_execution(
            action_id, argv, started_at, ended_at, duration_ms, exit_code, timed_out, stdout, stderr
        )
        return ExecutionRecord(
            execution_id=eid, stdout=stdout, duration_ms=duration_ms,
            exit_code=exit_code, stderr=stderr, timed_out=timed_out,
        )

    # -- internals --------------------------------------------------------- #

    def _resolved_http_url(self, guardrail: GuardrailResult) -> str:
        """Build the root URL from the host and port already resolved by
        guardrails.

        Web tools must never infer a default port (80/443) or accept a
        destination URL from the Planner. The scope resolver supplies both
        components, and the shared HTTP URL builder formats them
        consistently.
        """
        if not guardrail.resolved_host or guardrail.resolved_port is None:
            raise RuntimeError("web tool requires a scope-resolved host and port")

        return http_client_tool.build_url(
            guardrail.resolved_host,
            guardrail.resolved_port,
            "/",
        )

    def _dispatch(self, decision: AgentDecision, guardrail: GuardrailResult, mission_db_id: Optional[int] = None):
        tool = decision.tool
        params = guardrail.validated_parameters

        if tool == "nmap":
            return nmap_tool.run(self.runtime.policy.arsenal, guardrail.template.name, guardrail.resolved_host, params)
        if tool == "whatweb":
            url = self._resolved_http_url(guardrail)
            return whatweb_tool.run(self.runtime.policy.arsenal, guardrail.template.name, url, params)
        if tool == "nikto":
            url = self._resolved_http_url(guardrail)
            return nikto_tool.run(self.runtime.policy.arsenal, guardrail.template.name, url, params)
        if tool == "ffuf":
            url = self._resolved_http_url(guardrail)
            return ffuf_tool.run(self.runtime.policy.arsenal, guardrail.template.name, url, params)
        if tool == "http_client":
            raw_params = {k: v for k, v in decision.parameters.items() if k not in ("template", "host", "port")}
            return http_client_tool.run(
                self.runtime.policy.arsenal, guardrail.template.name,
                guardrail.resolved_host, guardrail.resolved_port, raw_params,
            )
        if tool == "kerberos":
            scope_target = self.runtime.policy.scope.get(TargetId.normalize(decision.target_id))
            if guardrail.template.name == "asrep_roast":
                return kerberos_tool.run_asrep_roast(
                    self.runtime.policy.arsenal, scope_target, guardrail.resolved_host, params
                )
            if guardrail.template.name == "kerberoast":
                return kerberos_tool.run_kerberoast(
                    self.runtime.policy.arsenal, scope_target, guardrail.resolved_host, params
                )
            raise RuntimeError(f"no executor wired up for kerberos template {guardrail.template.name!r}")
        if tool == "man_page":
            return man_page_tool.run(self.runtime.policy.arsenal, decision.parameters["tool"])
        if tool == "cve_lookup":
            key = cve_lookup_tool.cache_key(
                product=decision.parameters.get("product"),
                version=decision.parameters.get("version"),
                cve_id=decision.parameters.get("cve_id"),
            )
            cached = self.runtime.store.cached_cve(key)
            if cached is not None:
                payload, fetched_at = cached
                return cve_lookup_tool.CveResult.from_dict(payload, from_cache=True)
            result = cve_lookup_tool.lookup(
                product=decision.parameters.get("product"),
                version=decision.parameters.get("version"),
                cve_id=decision.parameters.get("cve_id"),
            )
            if result.status in ("ok", "not_found"):
                self.runtime.store.cache_cve(key, result.to_dict())
            return result
        if tool == "record_finding":
            return self._dispatch_record_finding(decision, mission_db_id)
        if tool == "foothold":
            scope_target = self.runtime.policy.scope.get(TargetId.normalize(decision.target_id))
            if guardrail.template.name == "linpeas":
                return foothold_tool.run_linpeas(self.runtime.policy.arsenal, scope_target, guardrail.resolved_host, params)
            if guardrail.template.name == "winpeas":
                return foothold_tool.run_winpeas(self.runtime.policy.arsenal, scope_target, guardrail.resolved_host, params)
            raise RuntimeError(f"no executor wired up for foothold template {guardrail.template.name!r}")
        if tool == "hashcat":
            return self._dispatch_hashcat(decision, guardrail, mission_db_id)
        if tool == "credential_probe":
            return self._dispatch_credential_probe(decision, guardrail, mission_db_id)
        if tool == "kerbrute":
            scope_target = self.runtime.policy.scope.get(TargetId.normalize(decision.target_id))
            return kerbrute_tool.run_userenum(self.runtime.policy.arsenal, scope_target, guardrail.resolved_host, params)
        if tool == "ldapdomaindump":
            scope_target = self.runtime.policy.scope.get(TargetId.normalize(decision.target_id))
            return ldapdomaindump_tool.run_dump(self.runtime.policy.arsenal, scope_target, guardrail.resolved_host, params)
        if tool == "sqlmap":
            url = self._resolved_http_url(guardrail)
            return sqlmap_tool.run(self.runtime.policy.arsenal, guardrail.template.name, url, params)
        raise RuntimeError(f"no executor wired up for tool {tool!r}")  # guardrails should have already rejected this

    def _require_int_evidence_step(self, params: dict, tool_label: str) -> int:
        try:
            return int(params["evidence_step"])
        except (KeyError, TypeError, ValueError):
            raise ParameterError(f"{tool_label}: 'evidence_step' must be the integer step number of a prior action")

    def _resolve_evidence_step(self, mission_db_id: Optional[int], step: int, tool_label: str) -> tuple[dict, dict]:
        """Shared by record_finding, hashcat and credential_probe: resolves
        a cited 'evidence_step' against the real, already-recorded actions
        of THIS mission (MissionPolicy.md section 9.1: 'no evidence, no
        finding/no action', never taken on trust from the LLM's own claim).
        Returns (the matched action dict, its last execution dict) -- the
        caller decides what more, if anything, that evidence must look like
        (e.g. hashcat requires it be a kerberos run that actually captured a
        hash; credential_probe only requires that it exists and ran, since
        judging whether the citation is actually convincing is the human
        approver's job, not this method's -- see credential_probe_tool.py's
        module docstring)."""
        if mission_db_id is None:
            raise ParameterError(f"{tool_label}: no mission context to resolve evidence against")
        actions = self.runtime.store.list_actions(mission_db_id)
        match = next((a for a in actions if a["step"] == step), None)
        if match is None:
            raise ParameterError(f"{tool_label}: no action at step {step} in this mission")
        executions = match.get("executions") or []
        if not executions:
            raise ParameterError(
                f"{tool_label}: step {step} ({match['tool']}) was never executed -- "
                "cite a step that actually ran (section 9.1: no evidence, no finding)"
            )
        return match, executions[-1]

    def _dispatch_hashcat(self, decision: AgentDecision, guardrail: GuardrailResult, mission_db_id: Optional[int]):
        """Resolves 'evidence_step' to a real prior kerberos execution in
        THIS mission and pulls the actual hash text out of its stdout
        (analysis.extract_kerberos_hash -- the same function
        record_kerberos_finding uses, so the two can never disagree about
        what counts as a recovered hash) before hashcat_tool.run ever sees
        it -- the LLM never supplies a hash string itself."""
        params = guardrail.validated_parameters
        step = self._require_int_evidence_step(params, "hashcat")
        match, evidence = self._resolve_evidence_step(mission_db_id, step, "hashcat")
        expected_template = "asrep_roast" if guardrail.template.name == "crack_asrep_hash" else "kerberoast"
        hash_text = None
        if match["tool"] == "kerberos":
            hash_text = analysis.extract_kerberos_hash(expected_template, evidence.get("stdout") or "")
        if not hash_text:
            raise ParameterError(
                f"hashcat: step {step} ({match['tool']}) does not contain a crackable "
                f"{expected_template} hash -- 'evidence_step' must cite the kerberos action in "
                "this mission that actually captured one"
            )
        return hashcat_tool.run(self.runtime.policy.arsenal, guardrail.template.name, hash_text)

    def _dispatch_credential_probe(self, decision: AgentDecision, guardrail: GuardrailResult, mission_db_id: Optional[int]):
        """Confirms 'evidence_step' cites a real, executed prior action in
        THIS mission (shape/existence only -- whether that citation is
        actually convincing is the human approver's call, made from the
        same preview that already shows them the cited step's own evidence;
        see this module's preview_command and credential_probe_tool.py's
        module docstring) before ever reaching hydra/kerbrute."""
        params = guardrail.validated_parameters
        step = self._require_int_evidence_step(params, "credential_probe")
        self._resolve_evidence_step(mission_db_id, step, "credential_probe")
        scope_target = self.runtime.policy.scope.get(TargetId.normalize(decision.target_id))
        if guardrail.template.name == "hydra":
            return credential_probe_tool.run_hydra(self.runtime.policy.arsenal, scope_target, guardrail.resolved_host, params)
        if guardrail.template.name == "kerbrute_spray":
            return credential_probe_tool.run_kerbrute_spray(self.runtime.policy.arsenal, scope_target, guardrail.resolved_host, params)
        raise RuntimeError(f"no executor wired up for credential_probe template {guardrail.template.name!r}")

    def _dispatch_record_finding(self, decision: AgentDecision, mission_db_id: Optional[int]):
        """record_finding is bookkeeping, not a target-touching tool -- it
        never runs a process or hits a network. It turns the Planner's own
        read of an *already-executed* step into a properly evidence-linked
        Finding instead of letting that read evaporate once the conversation
        moves on (MissionPolicy.md section 9.1: 'no evidence, no finding',
        so the evidence has to be a real, already-recorded execution in this
        same mission, never free narration). Stashes its result as JSON in
        stdout, same convention cve_lookup uses (see _execution_fields),
        for AnalystAgent.record_execution_analysis / analysis.record_llm_finding
        to turn into a real Store.add_finding call."""
        params = decision.parameters
        step = self._require_int_evidence_step(params, "record_finding")
        match, evidence = self._resolve_evidence_step(mission_db_id, step, "record_finding")
        description = str(params.get("description", "")).strip()
        excerpt_source = (evidence.get("stdout") or "").strip()[:800]
        excerpt = (
            f"{description}\n\nEvidence (step {step}, tool {match['tool']}):\n{excerpt_source}"
        ).strip()[:4000]

        payload = {
            "title": str(params.get("title", "")).strip()[:200],
            "category": (str(params["category"]).strip()[:120] if params.get("category") else None),
            "confidence": params["confidence"],
            "evidence_execution_id": evidence["id"],
            "evidence_excerpt": excerpt,
            "remediation": (str(params["remediation"]).strip()[:2000] if params.get("remediation") else None),
        }
        return ToolResult(
            tool="record_finding", template="record_finding", argv=None,
            returncode=0, stdout=json.dumps(payload), stderr="",
            timed_out=False, duration_seconds=0.0,
        )

    @staticmethod
    def _execution_fields(tool: str, result) -> tuple[list[str], Optional[int], bool, str, str]:
        """Normalises a tool's result into (argv, exit_code, timed_out,
        stdout, stderr) for Store.record_execution, regardless of whether it
        came back as tools.base.ToolResult (subprocess tools, http_client) or
        cve_lookup_tool.CveResult (which has a different shape).

        Convention analysis.correlate_cve_findings() relies on: a cve_lookup
        execution's structured result is stashed as JSON in that execution's
        own `stdout` column (it has no real subprocess output of its own)."""
        if isinstance(result, ToolResult):
            argv = result.argv or [tool]
            return argv, result.returncode, result.timed_out, result.stdout, result.stderr
        # cve_lookup_tool.CveResult: no process, no argv.
        argv = ["cve_lookup", result.cve_id or "(search)"]
        exit_code = 0 if result.status in ("ok", "not_found") else 1
        stdout = json.dumps(result.to_dict())
        stderr = result.error or ""
        return argv, exit_code, False, stdout, stderr
