"""Loads policy/scope.json, policy/policy.json and policy/arsenal.json into
structured, validated objects.

This module is deliberately the only place in the codebase that parses
those three files. Everything downstream (guardrails, tool wrappers,
reporting) asks *this* module "is this host/port in scope?" or "what level
is this tool+template?" rather than re-reading JSON itself, so a scope fix
only ever has to happen in one place.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Union

from rofired.agents import config
from rofired.agents.schemas import AuthLevel, TargetId

IPNetOrAddr = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class PolicyLoadError(RuntimeError):
    """Raised when a policy file is missing, malformed, or internally
    inconsistent in a way that cannot be safely resolved (as opposed to
    the discrepancies this loader resolves conservatively and just warns
    about, e.g. ScopeConfig.warnings)."""


# --------------------------------------------------------------------------- #
# scope.json
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ScopeTarget:
    target_id: TargetId
    # The *effective* allowed hosts: the intersection of the target's own
    # listed ips and the allowed ip_ranges, which is the stricter of the two
    # readings (MissionPolicy.md: "the stricter rule applies"). A host must
    # appear here, exactly, to ever be touched.
    allowed_hosts: frozenset[str]
    # Ports listed in scope.json. The literal string "all" means no port
    # restriction for this target (still subject to the arsenal + levels).
    allowed_ports: Union[frozenset[int], str]
    request_message: str
    # Only meaningful for an Active Directory target (goad_mini). None for
    # vampi/metasploitable2. kerberos_tool.py refuses to run at all without
    # this set -- it never guesses a domain name.
    ad_domain: Optional[str] = None

    def host_in_scope(self, host: str) -> bool:
        return host in self.allowed_hosts

    def port_in_scope(self, port: int) -> bool:
        if self.allowed_ports == "all":
            return True
        return port in self.allowed_ports  # type: ignore[operator]


@dataclass
class ScopeConfig:
    targets: dict[TargetId, ScopeTarget]
    # Non-fatal issues found while loading (e.g. a target.ips entry that
    # falls outside allowed.ip_ranges and was therefore excluded). Surfaced
    # so the CLI/report can tell the operator about them instead of silently
    # narrowing scope.
    warnings: list[str] = field(default_factory=list)

    def get(self, target_id: TargetId) -> ScopeTarget:
        try:
            return self.targets[target_id]
        except KeyError:
            raise PolicyLoadError(f"{target_id.value!r} is not in scope.json at all")


def _parse_ports(raw: list[str]) -> Union[frozenset[int], str]:
    if raw == ["all"]:
        return "all"
    ports: set[int] = set()
    for p in raw:
        if p == "all":
            return "all"
        ports.add(int(p))
    return frozenset(ports)


def load_scope(path: Path = config.SCOPE_JSON_PATH) -> ScopeConfig:
    if not path.is_file():
        raise PolicyLoadError(f"scope file not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))

    targets: dict[TargetId, ScopeTarget] = {}
    warnings: list[str] = []

    for entry in raw.get("targets", []):
        try:
            tid = TargetId.normalize(entry["id"])
        except ValueError as exc:
            raise PolicyLoadError(str(exc)) from exc

        target_ips = set(entry.get("target", {}).get("ips", []))
        allowed_ranges = [
            ipaddress.ip_network(r, strict=False)
            for r in entry.get("allowed", {}).get("ip_ranges", [])
        ]

        effective: set[str] = set()
        for ip in target_ips:
            addr = ipaddress.ip_address(ip)
            if any(addr in net for net in allowed_ranges):
                effective.add(ip)
            else:
                warnings.append(
                    f"{tid.value}: {ip} is listed under target.ips but is NOT "
                    "covered by any allowed.ip_ranges entry -- treated as "
                    "OUT OF SCOPE until the scope file is corrected and "
                    "re-validated by the supervisor."
                )

        if not effective:
            warnings.append(
                f"{tid.value}: scope.json resolves to ZERO in-scope hosts "
                "for this target (every target.ips entry fell outside "
                "allowed.ip_ranges, or target.ips was empty)."
            )

        ad_domain = entry.get("ad_domain")
        if tid == TargetId.GOAD_MINI and not ad_domain:
            warnings.append(
                "goad_mini: no 'ad_domain' set in scope.json -- any Kerberos-based "
                "tool (asrep_roast/kerberoast) will refuse to run until the lab's "
                "real AD domain name is confirmed and added."
            )

        targets[tid] = ScopeTarget(
            target_id=tid,
            allowed_hosts=frozenset(effective),
            allowed_ports=_parse_ports(entry.get("allowed", {}).get("ports", [])),
            request_message=entry.get("request_message", ""),
            ad_domain=ad_domain,
        )

    missing = set(TargetId) - set(targets)
    if missing:
        warnings.append(
            "scope.json is missing an entry for: "
            + ", ".join(sorted(t.value for t in missing))
            + " -- that target cannot be engaged at all until added."
        )

    return ScopeConfig(targets=targets, warnings=warnings)


# --------------------------------------------------------------------------- #
# policy.json
# --------------------------------------------------------------------------- #

@dataclass
class PolicyConfig:
    raw: dict
    version: str

    def global_limits(self) -> list[dict]:
        return self.raw.get("global_limits", [])

    def target_limits(self, target_id: TargetId) -> dict:
        try:
            return self.raw["targets"][target_id.value]
        except KeyError:
            raise PolicyLoadError(f"{target_id.value!r} is not in policy.json at all")


def load_policy(path: Path = config.POLICY_JSON_PATH) -> PolicyConfig:
    if not path.is_file():
        raise PolicyLoadError(f"policy file not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))

    missing = set(TargetId) - {TargetId.normalize(k) for k in raw.get("targets", {})}
    if missing:
        raise PolicyLoadError(
            "policy.json is missing per-target limits for: "
            + ", ".join(sorted(t.value for t in missing))
        )

    return PolicyConfig(raw=raw, version=raw.get("version", "unknown"))


# --------------------------------------------------------------------------- #
# arsenal.json
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ArsenalTemplate:
    tool: str
    name: str
    level: AuthLevel
    args: list[str] = field(default_factory=list)
    method: str | None = None  # for the in-process http_client tool
    parameters: dict = field(default_factory=dict)
    timeout_seconds: int = 120
    description: str = ""
    # Per-template override of the tool's binary (e.g. "kerberos" has one
    # arsenal entry but two different Impacket scripts, one per template).
    # Falls back to ArsenalEntry.binary when not set.
    binary: str | None = None


@dataclass(frozen=True)
class ArsenalEntry:
    tool: str
    binary: str | None
    min_version: str | None
    templates: dict[str, ArsenalTemplate]


@dataclass
class ArsenalConfig:
    raw: dict
    tools: dict[str, ArsenalEntry]

    def template(self, tool: str, template_name: str) -> ArsenalTemplate:
        try:
            entry = self.tools[tool]
        except KeyError:
            raise PolicyLoadError(
                f"tool {tool!r} is not in the arsenal manifest -- it does not "
                "exist for the agent (MissionPolicy.md 6.1)"
            )
        try:
            return entry.templates[template_name]
        except KeyError:
            raise PolicyLoadError(
                f"{tool!r} has no template named {template_name!r} in the "
                "arsenal manifest"
            )

    def known_tools(self) -> list[str]:
        return sorted(self.tools)


def load_arsenal(path: Path = config.ARSENAL_JSON_PATH) -> ArsenalConfig:
    if not path.is_file():
        raise PolicyLoadError(f"arsenal manifest not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))

    tools: dict[str, ArsenalEntry] = {}
    for tool_name, tool_def in raw.get("tools", {}).items():
        templates = {}
        for tmpl_name, tmpl_def in tool_def.get("templates", {}).items():
            templates[tmpl_name] = ArsenalTemplate(
                tool=tool_name,
                name=tmpl_name,
                level=AuthLevel(tmpl_def["level"]),
                args=list(tmpl_def.get("args", [])),
                method=tmpl_def.get("method"),
                parameters=tmpl_def.get("parameters", {}),
                timeout_seconds=int(tmpl_def.get("timeout_seconds", 120)),
                description=tmpl_def.get("description", ""),
                binary=tmpl_def.get("binary"),
            )
        tools[tool_name] = ArsenalEntry(
            tool=tool_name,
            binary=tool_def.get("binary"),
            min_version=tool_def.get("min_version"),
            templates=templates,
        )

    return ArsenalConfig(raw=raw, tools=tools)


# --------------------------------------------------------------------------- #
# Convenience: load everything at once
# --------------------------------------------------------------------------- #

@dataclass
class LoadedPolicy:
    scope: ScopeConfig
    policy: PolicyConfig
    arsenal: ArsenalConfig
    mission_policy_text: str

    @property
    def warnings(self) -> list[str]:
        return list(self.scope.warnings)


def load_all() -> LoadedPolicy:
    mission_policy_text = config.MISSION_POLICY_PATH.read_text(encoding="utf-8")
    return LoadedPolicy(
        scope=load_scope(),
        policy=load_policy(),
        arsenal=load_arsenal(),
        mission_policy_text=mission_policy_text,
    )
