"""Logical multi-WAN model shared by every routing backend.

The model is deliberately small and backend-agnostic: uplinks describe health
tracking and economics metadata; policies describe ordered/weighted selection;
rules map traffic to the active policy. Backend renderers translate it to UCI
sections without leaking backend section names into the policy layer.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from shell_safe import ValidationError, interface_name, sh_quote

BACKENDS = ("mwan3", "mwan3-nft", "mwan4")

_BACKEND_SERVICE = {"mwan3": "mwan3", "mwan3-nft": "mwan3", "mwan4": "mwan4"}
_BACKEND_CONFIG = {"mwan3": "mwan3", "mwan3-nft": "mwan3", "mwan4": "mwan4"}
_POLICY_NAME_RE = re.compile(r"^[A-Za-z0-9_]+$")
_HEX_MASK_RE = re.compile(r"^0x[0-9A-Fa-f]{1,8}$")
_FLUSH_ACTIONS_BY_BACKEND = {
    "mwan3": ("ifup", "ifdown"),
    # dl12345/mwan3 also accepts tracker-transition actions.
    "mwan3-nft": ("ifup", "ifdown", "connected", "disconnected"),
    "mwan4": ("ifup", "ifdown"),
}
_TRACK_METHODS = ("ping", "arping", "httping", "nping-tcp", "nping-udp", "nping-icmp", "nslookup")


def backend_service(backend: str) -> str:
    return _BACKEND_SERVICE[backend]


def backend_config(backend: str) -> str:
    return _BACKEND_CONFIG[backend]


@dataclass(frozen=True)
class Uplink:
    """One WAN uplink tracked by the backend."""

    name: str
    device: str | None = None
    metric: int = 1
    weight: int = 1
    enabled: bool = True
    family: str = "ipv4"
    track_ips: tuple[str, ...] = ()
    reliability: int = 1
    count: int = 1
    timeout: int = 2
    interval: int = 5
    down: int = 3
    up: int = 8
    track_method: str = "ping"
    # Optional: delay this uplink's return-to-service after recovery by
    # raising its tracker `up` threshold (failback hold, seconds).
    failback_hold_seconds: int | None = None
    metered: bool = False
    flush_conntrack: tuple[str, ...] = ()
    # Optional quality thresholds (mwan3/mwan4 check_quality).
    check_quality: bool = False
    failure_latency: int = 1000
    recovery_latency: int = 500
    failure_loss: int = 40
    recovery_loss: int = 10

    def effective_up(self) -> int:
        """Tracker `up` threshold after applying the optional failback hold."""
        if self.failback_hold_seconds is None:
            return self.up
        import math
        held = math.ceil(self.failback_hold_seconds / self.interval)
        return max(self.up, held)

    def validate(self, backend: str) -> None:
        interface_name(self.name, "uplink name")
        if self.device is not None:
            interface_name(self.device, "uplink device")
        if self.family not in ("ipv4", "ipv6"):
            raise ValidationError(f"uplink {self.name!r}: family must be ipv4 or ipv6")
        if not self.track_ips:
            raise ValidationError(f"uplink {self.name!r}: at least one track_ip is required")
        for ip in self.track_ips:
            try:
                parsed = ipaddress.ip_address(ip)
            except ValueError as exc:
                raise ValidationError(f"uplink {self.name!r}: invalid track_ip {ip!r}") from exc
            want_v6 = self.family == "ipv6"
            if (parsed.version == 6) != want_v6:
                raise ValidationError(
                    f"uplink {self.name!r}: track_ip {ip!r} does not match family {self.family}"
                )
        if not 1 <= self.reliability <= len(self.track_ips):
            raise ValidationError(
                f"uplink {self.name!r}: reliability must be between 1 and {len(self.track_ips)}"
            )
        for field_name, minimum in (
            ("metric", 1), ("weight", 1), ("count", 1), ("timeout", 1),
            ("interval", 1), ("down", 1), ("up", 1),
        ):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise ValidationError(f"uplink {self.name!r}: {field_name} must be an integer >= {minimum}")
        hold = self.failback_hold_seconds
        if hold is not None and (isinstance(hold, bool) or not isinstance(hold, int) or hold < 1):
            raise ValidationError(
                f"uplink {self.name!r}: failback_hold_seconds must be an integer >= 1"
            )
        if self.track_method not in _TRACK_METHODS:
            raise ValidationError(
                f"uplink {self.name!r}: track_method must be one of: {', '.join(_TRACK_METHODS)}"
            )
        allowed_flush = _FLUSH_ACTIONS_BY_BACKEND[backend]
        for action in self.flush_conntrack:
            if action not in allowed_flush:
                raise ValidationError(
                    f"uplink {self.name!r}: flush_conntrack action {action!r} must be one of: "
                    f"{', '.join(allowed_flush)}"
                )
        for field_name in ("failure_latency", "recovery_latency", "failure_loss", "recovery_loss"):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValidationError(f"uplink {self.name!r}: {field_name} must be an integer >= 0")


@dataclass(frozen=True)
class Member:
    """A member of a policy: which uplink, its tier metric and weight."""

    uplink: str
    metric: int = 1
    weight: int = 1

    def validate(self, policy_name: str, uplink_names: set[str]) -> None:
        interface_name(self.uplink, "policy member uplink")
        if self.uplink not in uplink_names:
            raise ValidationError(f"policy {policy_name!r}: unknown uplink {self.uplink!r}")
        for field_name, value in (("metric", self.metric), ("weight", self.weight)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValidationError(
                    f"policy {policy_name!r}: member {self.uplink!r} {field_name} must be an integer >= 1"
                )


@dataclass(frozen=True)
class Policy:
    """An ordered/weighted routing policy (mwan3 policy / mwan4 strategy)."""

    name: str
    members: tuple[Member, ...] = ()
    last_resort: str = "default"  # default | unreachable | blackhole

    def validate(self, uplink_names: set[str]) -> None:
        if not _POLICY_NAME_RE.fullmatch(self.name):
            raise ValidationError("policy name must contain only letters, digits, and underscores")
        if len(self.name) > 15:
            raise ValidationError(
                "policy name must be at most 15 characters "
                "(mwan3 iptables/nft chain-name limit)"
            )
        if not self.members:
            raise ValidationError(f"policy {self.name!r}: at least one member is required")
        seen: set[str] = set()
        for member in self.members:
            member.validate(self.name, uplink_names)
            if member.uplink in seen:
                raise ValidationError(f"policy {self.name!r}: duplicate member uplink {member.uplink!r}")
            seen.add(member.uplink)
        if self.last_resort not in ("default", "unreachable", "blackhole"):
            raise ValidationError(f"policy {self.name!r}: last_resort must be default, unreachable or blackhole")


@dataclass(frozen=True)
class Rule:
    """Traffic classification rule (default IPv4/IPv6 rule or sticky HTTPS)."""

    name: str
    policy: str
    family: str = "ipv4"
    dest_ip: str | None = None
    src_ip: str | None = None
    dest_port: str | None = None
    src_port: str | None = None
    proto: str | None = None
    sticky: bool = False
    timeout: int | None = None

    def validate(self, policy_names: set[str]) -> None:
        if not _POLICY_NAME_RE.fullmatch(self.name):
            raise ValidationError("rule name must contain only letters, digits, and underscores")
        if len(self.name) > 15:
            raise ValidationError(
                "rule name must be at most 15 characters "
                "(mwan3/dl12345 nft chain-name limit, dl12345/mwan3#29)"
            )
        if self.policy not in policy_names:
            raise ValidationError(f"rule {self.name!r}: unknown policy {self.policy!r}")
        if self.family not in ("ipv4", "ipv6"):
            raise ValidationError(f"rule {self.name!r}: family must be ipv4 or ipv6")
        if self.dest_ip is not None:
            try:
                ipaddress.ip_network(self.dest_ip, strict=False)
            except ValueError as exc:
                raise ValidationError(f"rule {self.name!r}: invalid dest_ip {self.dest_ip!r}") from exc
        if self.src_ip is not None:
            try:
                ipaddress.ip_network(self.src_ip, strict=False)
            except ValueError as exc:
                raise ValidationError(f"rule {self.name!r}: invalid src_ip {self.src_ip!r}") from exc
        if self.proto is not None and self.proto not in ("tcp", "udp", "icmp", "icmpv6", "all"):
            raise ValidationError(f"rule {self.name!r}: unsupported proto {self.proto!r}")
        for field_name in ("dest_port", "src_port"):
            value = getattr(self, field_name)
            if value is None:
                continue
            if not re.fullmatch(r"[0-9][0-9,:-]*", value):
                raise ValidationError(f"rule {self.name!r}: invalid {field_name} {value!r}")
        if self.timeout is not None and (isinstance(self.timeout, bool) or self.timeout < 1):
            raise ValidationError(f"rule {self.name!r}: timeout must be an integer >= 1")


@dataclass(frozen=True)
class MultiWANConfig:
    """Complete logical multi-WAN configuration."""

    backend: str = "mwan3"
    uplinks: tuple[Uplink, ...] = ()
    policies: tuple[Policy, ...] = ()
    active_policy: str = "failover"
    rules: tuple[Rule, ...] = ()
    mmx_mask: str = "0x3F00"
    enable_ipv6: bool = False
    https_sticky: bool = True

    def validate(self) -> None:
        if self.backend not in BACKENDS:
            raise ValidationError(f"backend must be one of: {', '.join(BACKENDS)}")
        if not _HEX_MASK_RE.fullmatch(self.mmx_mask):
            raise ValidationError("mmx_mask must be a hexadecimal 0x... value")
        mask = int(self.mmx_mask, 16)
        if mask <= 0 or mask > 0xFFFFFFFF:
            raise ValidationError("mmx_mask must be a non-zero 32-bit mask")
        if not self.uplinks:
            raise ValidationError("at least one uplink is required")
        names = [u.name for u in self.uplinks]
        if len(set(names)) != len(names):
            raise ValidationError("uplink names must be unique")
        for uplink in self.uplinks:
            uplink.validate(self.backend)
        if not self.policies:
            raise ValidationError("at least one policy is required")
        pnames = [p.name for p in self.policies]
        if len(set(pnames)) != len(pnames):
            raise ValidationError("policy names must be unique")
        for policy in self.policies:
            policy.validate(set(names))
        if self.active_policy not in pnames:
            raise ValidationError(f"active_policy {self.active_policy!r} is not defined")
        rnames: set[str] = set()
        for rule in self.rules:
            rule.validate(set(pnames))
            if rule.name in rnames:
                raise ValidationError(f"duplicate rule name {rule.name!r}")
            rnames.add(rule.name)
        has_v4 = any(u.family == "ipv4" for u in self.uplinks)
        has_v6 = any(u.family == "ipv6" for u in self.uplinks)
        if self.enable_ipv6 and not has_v6:
            # IPv6 rules only make sense with an IPv6-capable uplink; keep the
            # failure loud rather than silently rendering an unreachable rule.
            raise ValidationError("enable_ipv6 requires at least one ipv6 uplink")
        if not has_v4 and not (self.enable_ipv6 and has_v6):
            raise ValidationError(
                "at least one ipv4 uplink is required unless enable_ipv6 is true "
                "and an ipv6 uplink is defined"
            )
        # UCI section names share one namespace per config file.  Validate
        # collisions early so an apply can never silently overwrite a policy,
        # member, rule, or uplink section.
        sections: dict[str, str] = {"globals": "globals"}
        for uplink in self.uplinks:
            if uplink.name in sections:
                raise ValidationError(
                    f"section name collision: uplink {uplink.name!r} conflicts with {sections[uplink.name]}"
                )
            sections[uplink.name] = f"uplink {uplink.name!r}"
        for policy in self.policies:
            if policy.name == "globals":
                raise ValidationError("policy name 'globals' is reserved")
            if policy.name in sections:
                raise ValidationError(
                    f"section name collision: policy {policy.name!r} conflicts with {sections[policy.name]}"
                )
            sections[policy.name] = f"policy {policy.name!r}"
            for idx, _member in enumerate(policy.members, start=1):
                mname = f"cw_{policy.name}_{idx}"
                if mname in sections:
                    raise ValidationError(
                        f"section name collision: member {mname!r} conflicts with {sections[mname]}"
                    )
                sections[mname] = f"member {mname!r}"
        for rule in self.default_rules():
            if rule.name in sections:
                raise ValidationError(
                    f"section name collision: rule {rule.name!r} conflicts with {sections[rule.name]}"
                )
            sections[rule.name] = f"rule {rule.name!r}"

    def default_rules(self) -> tuple[Rule, ...]:
        """Rules Conwrt owns: default v4 (+v6), optional sticky HTTPS, custom."""
        has_v4 = any(u.family == "ipv4" for u in self.uplinks)
        has_v6 = any(u.family == "ipv6" for u in self.uplinks)
        rules: list[Rule] = []
        if has_v4:
            rules.append(Rule(name="cw_default_v4", policy=self.active_policy,
                              family="ipv4", dest_ip="0.0.0.0/0"))
        if self.enable_ipv6 and has_v6:
            rules.append(Rule(name="cw_default_v6", policy=self.active_policy,
                              family="ipv6", dest_ip="::/0"))
        if self.https_sticky and has_v4:
            rules.append(Rule(name="cw_https", policy=self.active_policy,
                              family="ipv4", dest_port="443", proto="tcp", sticky=True))
        rules.extend(self.rules)
        return tuple(rules)

    def to_dict(self) -> dict[str, Any]:
        """Logical config as a JSON-serializable dict (round-trippable)."""
        return asdict(self)

    def effective_rules(self) -> tuple[Rule, ...]:
        """Rules Conwrt owns: default v4 (+v6), optional sticky HTTPS, custom."""
        return self.default_rules()


def _uplink_from_dict(raw: dict[str, Any]) -> Uplink:
    allowed = {f for f in Uplink.__dataclass_fields__}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValidationError(f"uplink has unknown field(s): {', '.join(unknown)}")
    kwargs = dict(raw)
    kwargs["track_ips"] = tuple(kwargs.get("track_ips", ()))
    kwargs["flush_conntrack"] = tuple(kwargs.get("flush_conntrack", ()))
    return Uplink(**kwargs)


def _policy_from_dict(raw: dict[str, Any]) -> Policy:
    allowed = {f for f in Policy.__dataclass_fields__}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValidationError(f"policy has unknown field(s): {', '.join(unknown)}")
    members = tuple(
        Member(**m) if isinstance(m, dict) else m for m in raw.get("members", ())
    )
    return Policy(
        name=raw["name"],
        members=members,
        last_resort=raw.get("last_resort", "default"),
    )


def _rule_from_dict(raw: dict[str, Any]) -> Rule:
    allowed = {f for f in Rule.__dataclass_fields__}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValidationError(f"rule has unknown field(s): {', '.join(unknown)}")
    return Rule(**raw)


def parse_config(raw: dict[str, Any]) -> MultiWANConfig:
    allowed = {f for f in MultiWANConfig.__dataclass_fields__}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValidationError(f"config has unknown field(s): {', '.join(unknown)}")
    cfg = MultiWANConfig(
        backend=raw.get("backend", "mwan3"),
        uplinks=tuple(_uplink_from_dict(u) for u in raw.get("uplinks", ())),
        policies=tuple(_policy_from_dict(p) for p in raw.get("policies", ())),
        active_policy=raw.get("active_policy", "failover"),
        rules=tuple(_rule_from_dict(r) for r in raw.get("rules", ())),
        mmx_mask=raw.get("mmx_mask", "0x3F00"),
        enable_ipv6=bool(raw.get("enable_ipv6", False)),
        https_sticky=bool(raw.get("https_sticky", True)),
    )
    cfg.validate()
    return cfg


def load_config(path: str | Path) -> MultiWANConfig:
    p = Path(path)
    text = p.read_text()
    if p.suffix.lower() == ".json":
        return parse_config(json.loads(text))
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
        import tomli as tomllib  # type: ignore
    return parse_config(tomllib.loads(text))


def render_config_json(cfg: MultiWANConfig) -> str:
    """Deterministic JSON used by scripts and test fixtures."""
    return json.dumps(cfg.to_dict(), indent=2, sort_keys=True) + "\n"


def with_active_policy(cfg: MultiWANConfig, policy: str) -> MultiWANConfig:
    """Return a copy of *cfg* with *policy* as the active policy."""
    names = {p.name for p in cfg.policies}
    if policy not in names:
        raise ValidationError(
            f"unknown policy {policy!r}; available: {', '.join(sorted(names))}"
        )
    data = cfg.to_dict()
    data["active_policy"] = policy
    return parse_config(data)


def preset_dual_uplink(
    *,
    backend: str = "mwan3",
    primary: str = "wan",
    secondary: str = "wanb",
    track_ips: tuple[str, ...] = ("1.0.0.1", "1.1.1.1", "8.8.8.8", "8.8.4.4"),
    active_policy: str = "failover",
    secondary_metered: bool = False,
    primary_device: str | None = None,
    secondary_device: str | None = None,
    interval: int = 5,
    down: int = 3,
    up: int = 8,
    primary_weight: int = 1,
    secondary_weight: int = 1,
    reliability: int = 1,
    mmx_mask: str = "0x3F00",
) -> MultiWANConfig:
    """Standard two-uplink model used by the use-case and test fixtures.

    Policies rendered:
      * failover       — primary metric 1, secondary metric 2
      * balanced       — both metric 1, weighted primary_weight:secondary_weight
      * unmetered_first — unmetered metric 1, metered metric 2 (if any metered)
      * <primary>_only — only primary
      * <secondary>_only — only secondary
    """
    primary = interface_name(primary, "primary")
    secondary = interface_name(secondary, "secondary")
    uplinks = (
        Uplink(
            name=primary, device=primary_device, metric=1, weight=primary_weight,
            family="ipv4", track_ips=track_ips, reliability=reliability,
            interval=interval, down=down, up=up, metered=False,
        ),
        Uplink(
            name=secondary, device=secondary_device, metric=2, weight=secondary_weight,
            family="ipv4", track_ips=track_ips, reliability=reliability,
            interval=interval, down=down, up=up, metered=secondary_metered,
        ),
    )
    policies = [
        Policy(name="failover", members=(
            Member(uplink=primary, metric=1, weight=1),
            Member(uplink=secondary, metric=2, weight=1),
        )),
        Policy(name="balanced", members=(
            Member(uplink=primary, metric=1, weight=primary_weight),
            Member(uplink=secondary, metric=1, weight=secondary_weight),
        )),
        Policy(name=f"{primary}_only", members=(Member(uplink=primary, metric=1, weight=1),)),
        Policy(name=f"{secondary}_only", members=(Member(uplink=secondary, metric=1, weight=1),)),
    ]
    # unmetered_first is always the same ordered policy: primary (declared
    # unmetered) at metric 1, secondary at metric 2.  If the secondary is
    # metered this is the metered-vs-unmetered preference; if not, it is an
    # explicit named alias of failover for policy-switch tests and UIs.
    policies.append(Policy(name="unmetered_first", members=(
        Member(uplink=primary, metric=1, weight=1),
        Member(uplink=secondary, metric=2, weight=1),
    )))
    cfg = MultiWANConfig(
        backend=backend,
        uplinks=uplinks,
        policies=tuple(policies),
        active_policy=active_policy,
        mmx_mask=mmx_mask,
    )
    cfg.validate()
    return cfg
