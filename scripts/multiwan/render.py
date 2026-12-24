"""Render the logical multi-WAN model to backend UCI scripts and shell plans."""
from __future__ import annotations

import json
from dataclasses import asdict

from profile.ops import (
    BlankLine,
    Comment,
    Op,
    ServiceAction,
    ShellCommand,
    UciAddList,
    UciCommit,
    UciSet,
    render_shell,
)
from shell_safe import sh_quote, interface_name

from .model import (
    BACKENDS,
    MultiWANConfig,
    backend_config,
    backend_service,
    render_config_json,
)

_MANAGED_EOF = "CONWRT_MW_MANAGED"
_CONFIG_EOF = "CONWRT_MW_CONFIG"


def _section_type_ops(config: str, section: str, stype: str, managed: list[str]) -> list[Op]:
    """Delete any previous section of that name and recreate it with a type."""
    managed.append(section)
    return [
        ShellCommand(command=f"uci -q delete {config}.{section} >/dev/null 2>&1 || true"),
        ShellCommand(command=f"uci set {config}.{section}={stype}"),
    ]


def _delete_list_option(config: str, section: str, option: str) -> Op:
    # Tolerant delete: the option may not exist yet (and `set -e` is active
    # in the generated script).  UciDelete renders a bare `uci delete` that
    # exits non-zero on a missing option, so use the guarded shell form.
    return ShellCommand(
        command=f"uci -q delete {config}.{section}.{option} >/dev/null 2>&1 || true"
    )


def _mwan3_ops(cfg: MultiWANConfig, config: str) -> tuple[list[Op], list[str]]:
    ops: list[Op] = []
    managed: list[str] = []

    ops.append(Comment(text="globals"))
    ops.append(ShellCommand(command=f"uci -q get {config}.globals >/dev/null 2>&1 || uci set {config}.globals=globals"))
    ops.append(UciSet(config=config, section="globals", values={"mmx_mask": cfg.mmx_mask}))
    ops.append(BlankLine())

    for uplink in cfg.uplinks:
        ops.append(Comment(text=f"uplink {uplink.name}"))
        ops.extend(_section_type_ops(config, uplink.name, "interface", managed))
        ops.append(UciSet(config=config, section=uplink.name, values={
            "enabled": "1",
            "family": uplink.family,
            "reliability": str(uplink.reliability),
            "count": str(uplink.count),
            "timeout": str(uplink.timeout),
            "interval": str(uplink.interval),
            "down": str(uplink.down),
            "up": str(uplink.effective_up()),
            "track_method": uplink.track_method,
        }))
        if uplink.check_quality:
            ops.append(UciSet(config=config, section=uplink.name, values={
                "check_quality": "1",
                "failure_latency": str(uplink.failure_latency),
                "recovery_latency": str(uplink.recovery_latency),
                "failure_loss": str(uplink.failure_loss),
                "recovery_loss": str(uplink.recovery_loss),
            }))
        ops.append(_delete_list_option(config, uplink.name, "track_ip"))
        for ip in uplink.track_ips:
            ops.append(UciAddList(config=config, section=uplink.name, option="track_ip", value=ip))
        if uplink.flush_conntrack:
            ops.append(_delete_list_option(config, uplink.name, "flush_conntrack"))
            for action in uplink.flush_conntrack:
                ops.append(UciAddList(config=config, section=uplink.name,
                                      option="flush_conntrack", value=action))
        ops.append(BlankLine())

    for policy in cfg.policies:
        member_sections: list[str] = []
        for idx, member in enumerate(policy.members, start=1):
            mname = f"cw_{policy.name}_{idx}"
            member_sections.append(mname)
            ops.append(Comment(text=f"member {policy.name}/{member.uplink}"))
            ops.extend(_section_type_ops(config, mname, "member", managed))
            ops.append(UciSet(config=config, section=mname, values={
                "interface": member.uplink,
                "metric": str(member.metric),
                "weight": str(member.weight),
            }))
        # The UCI policy section name IS the policy name: mwan3 uses it as
        # the nft/iptables chain name (15-char limit) and rules reference it
        # directly through use_policy.
        pname = policy.name
        ops.append(Comment(text=f"policy {policy.name}"))
        ops.extend(_section_type_ops(config, pname, "policy", managed))
        for mname in member_sections:
            ops.append(UciAddList(config=config, section=pname, option="use_member", value=mname))
        ops.append(UciSet(config=config, section=pname, values={"last_resort": policy.last_resort}))
        ops.append(BlankLine())

    for rule in cfg.default_rules():
        ops.append(Comment(text=f"rule {rule.name} -> {rule.policy}"))
        ops.extend(_section_type_ops(config, rule.name, "rule", managed))
        values: dict[str, str] = {
            "use_policy": rule.policy,
            "family": rule.family,
        }
        if rule.dest_ip is not None:
            values["dest_ip"] = rule.dest_ip
        if rule.src_ip is not None:
            values["src_ip"] = rule.src_ip
        if rule.dest_port is not None:
            values["dest_port"] = rule.dest_port
        if rule.src_port is not None:
            values["src_port"] = rule.src_port
        if rule.proto is not None:
            values["proto"] = rule.proto
        if rule.sticky:
            values["sticky"] = "1"
        if rule.timeout is not None:
            values["timeout"] = str(rule.timeout)
        ops.append(UciSet(config=config, section=rule.name, values=values))
        ops.append(BlankLine())

    return ops, managed


def _mwan4_ops(cfg: MultiWANConfig, config: str) -> tuple[list[Op], list[str]]:
    ops: list[Op] = []
    managed: list[str] = []

    ops.append(Comment(text="globals"))
    ops.append(ShellCommand(command=f"uci -q get {config}.globals >/dev/null 2>&1 || uci set {config}.globals=globals"))
    ops.append(UciSet(config=config, section="globals", values={"mmx_mask": cfg.mmx_mask}))
    ops.append(BlankLine())

    for uplink in cfg.uplinks:
        ops.append(Comment(text=f"uplink {uplink.name}"))
        ops.extend(_section_type_ops(config, uplink.name, "interface", managed))
        ops.append(UciSet(config=config, section=uplink.name, values={
            "enabled": "1",
            "reliability": str(uplink.reliability),
            "count": str(uplink.count),
            "timeout": str(uplink.timeout),
            "interval": str(uplink.interval),
            "down": str(uplink.down),
            "up": str(uplink.effective_up()),
            "track_method": uplink.track_method,
        }))
        if uplink.check_quality:
            ops.append(UciSet(config=config, section=uplink.name, values={
                "check_quality": "1",
                "failure_latency": str(uplink.failure_latency),
                "recovery_latency": str(uplink.recovery_latency),
                "failure_loss": str(uplink.failure_loss),
                "recovery_loss": str(uplink.recovery_loss),
            }))
        for option in ("family", "track_ip", "flush_conntrack"):
            ops.append(_delete_list_option(config, uplink.name, option))
        ops.append(UciAddList(config=config, section=uplink.name, option="family", value=uplink.family))
        for ip in uplink.track_ips:
            ops.append(UciAddList(config=config, section=uplink.name, option="track_ip", value=ip))
        for action in uplink.flush_conntrack:
            ops.append(UciAddList(config=config, section=uplink.name,
                                  option="flush_conntrack", value=action))
        ops.append(BlankLine())

    for policy in cfg.policies:
        route_sections: list[str] = []
        for idx, member in enumerate(policy.members, start=1):
            rname = f"cw_{policy.name}_{idx}"
            route_sections.append(rname)
            ops.append(Comment(text=f"route {policy.name}/{member.uplink}"))
            ops.extend(_section_type_ops(config, rname, "route", managed))
            ops.append(UciSet(config=config, section=rname, values={
                "interface": member.uplink,
                "metric": str(member.metric),
                "weight": str(member.weight),
            }))
        pname = policy.name
        ops.append(Comment(text=f"strategy {policy.name}"))
        ops.extend(_section_type_ops(config, pname, "strategy", managed))
        for rname in route_sections:
            ops.append(UciAddList(config=config, section=pname, option="use_route", value=rname))
        ops.append(UciSet(config=config, section=pname, values={"last_resort": policy.last_resort}))
        ops.append(BlankLine())

    for rule in cfg.default_rules():
        ops.append(Comment(text=f"rule {rule.name} -> {rule.policy}"))
        ops.extend(_section_type_ops(config, rule.name, "rule", managed))
        values = {"use_strategy": rule.policy}
        if rule.dest_ip is not None:
            values["dest_ip"] = rule.dest_ip
        if rule.src_ip is not None:
            values["src_ip"] = rule.src_ip
        if rule.dest_port is not None:
            values["dest_port"] = rule.dest_port
        if rule.src_port is not None:
            values["src_port"] = rule.src_port
        if rule.proto is not None:
            values["proto"] = rule.proto
        if rule.sticky:
            values["sticky"] = "1"
        if rule.timeout is not None:
            values["timeout"] = str(rule.timeout)
        ops.append(UciSet(config=config, section=rule.name, values=values))
        ops.append(_delete_list_option(config, rule.name, "family"))
        ops.append(UciAddList(config=config, section=rule.name, option="family", value=rule.family))
        ops.append(BlankLine())

    return ops, managed


def render_config_ops(cfg: MultiWANConfig) -> tuple[list[Op], list[str]]:
    """Return (UCI ops, managed section names) for the configured backend."""
    cfg.validate()
    config = backend_config(cfg.backend)
    if cfg.backend == "mwan4":
        return _mwan4_ops(cfg, config)
    return _mwan3_ops(cfg, config)


def _heredoc(name: str, text: str) -> str:
    delimiter = _MANAGED_EOF if name.startswith("managed.") else _CONFIG_EOF
    if delimiter in text:
        raise ValueError(f"generated state content unexpectedly contains delimiter {delimiter}")
    if not text.endswith("\n"):
        text += "\n"
    return f"cat > \"$STATE_DIR/{name}\" <<'{delimiter}'\n{text}{delimiter}\n"


def render_apply_script(cfg: MultiWANConfig, *, include_state: bool = True) -> str:
    """Render a deterministic, idempotent apply script.

    The script:
      1. verifies the backend binary exists;
      2. saves the current backend config to ``.orig`` (first apply) and
         ``.last`` (every apply) under /etc/conwrt/multiwan/backup;
      3. clears UCI staging debris, deletes only previously Conwrt-managed
         sections, and on first apply removes the stock mwan3/mwan4 rules
         that would otherwise compete with the Conwrt default rule;
      4. creates all desired UCI sections, commits and restarts the service;
      5. records the managed section list and logical config for diagnostics
         and runtime policy changes.
    """
    cfg.validate()
    config = backend_config(cfg.backend)
    service = backend_service(cfg.backend)
    ops, managed = render_config_ops(cfg)
    cfg_json = render_config_json(cfg)
    if "CONWRT_MW_CONFIG" in cfg_json:
        raise ValueError("config contains the state heredoc delimiter")

    binary = "mwan4" if cfg.backend == "mwan4" else "mwan3"
    lines: list[str] = []
    lines.append("#!/bin/sh")
    lines.append(f"# conwrt multiwan apply — backend={cfg.backend}")
    lines.append("set -e")
    lines.append(f"command -v {binary} >/dev/null 2>&1 || {{ echo 'multiwan: {binary} is not installed' >&2; exit 127; }}")
    lines.append(f"STATE_DIR=/etc/conwrt/multiwan")
    lines.append(f"CONFIG={config}")
    lines.append(f"SERVICE={service}")
    lines.append("BACKUP_DIR=\"$STATE_DIR/backup\"")
    lines.append("mkdir -p \"$BACKUP_DIR\"")
    lines.append("")
    lines.append("# Backend switch: stop the previously managed backend if it differs.")
    lines.append("PREV_BACKEND=$(cat \"$STATE_DIR/backend\" 2>/dev/null || true)")
    lines.append("if [ -n \"$PREV_BACKEND\" ] && [ \"$PREV_BACKEND\" != " + sh_quote(cfg.backend) + " ]; then")
    lines.append("  case \"$PREV_BACKEND\" in")
    lines.append("    mwan4) /etc/init.d/mwan4 stop >/dev/null 2>&1 || true; /etc/init.d/mwan4 disable >/dev/null 2>&1 || true ;;")
    lines.append("    mwan3|mwan3-nft) /etc/init.d/mwan3 stop >/dev/null 2>&1 || true; /etc/init.d/mwan3 disable >/dev/null 2>&1 || true ;;")
    lines.append("  esac")
    lines.append("fi")
    lines.append("")
    lines.append("# Preserve the pre-Conwrt config once and the previous state on every apply.")
    lines.append("if [ -f \"/etc/config/$CONFIG\" ]; then")
    lines.append("  [ -f \"$BACKUP_DIR/$CONFIG.orig\" ] || cp \"/etc/config/$CONFIG\" \"$BACKUP_DIR/$CONFIG.orig\"")
    lines.append("  cp \"/etc/config/$CONFIG\" \"$BACKUP_DIR/$CONFIG.last\"")
    lines.append("fi")
    lines.append("if [ -f \"$STATE_DIR/managed.$CONFIG\" ]; then")
    lines.append("  cp \"$STATE_DIR/managed.$CONFIG\" \"$BACKUP_DIR/managed.$CONFIG.last\"")
    lines.append("else")
    lines.append("  rm -f \"$BACKUP_DIR/managed.$CONFIG.last\"")
    lines.append("fi")
    lines.append("")
    lines.append("# Clear staging debris from aborted runs, then remove only our managed sections.")
    lines.append("uci revert \"$CONFIG\" >/dev/null 2>&1 || true")
    lines.append("if [ -f \"$STATE_DIR/managed.$CONFIG\" ]; then")
    lines.append("  while IFS= read -r sec; do")
    lines.append("    [ -n \"$sec\" ] && uci -q delete \"$CONFIG.$sec\" >/dev/null 2>&1 || true")
    lines.append("  done < \"$STATE_DIR/managed.$CONFIG\"")
    lines.append("else")
    lines.append("  # First Conwrt apply: clear stock sections so only managed policy remains.")
    lines.append("  # The pre-Conwrt file is preserved in backup/$CONFIG.orig for rollback.")
    lines.append("  for sec in $(uci show \"$CONFIG\" 2>/dev/null | cut -d. -f2 | cut -d= -f1 | sort -u); do")
    lines.append("    [ \"$sec\" = \"globals\" ] && continue")
    lines.append("    uci -q delete \"$CONFIG.$sec\" >/dev/null 2>&1 || true")
    lines.append("  done")
    lines.append("fi")
    lines.append("")
    body = render_shell(ops)
    lines.append(body)
    lines.append("")
    lines.append("uci commit \"$CONFIG\"")
    lines.append("/etc/init.d/$SERVICE enable >/dev/null 2>&1 || true")
    if include_state:
        # Record state before restarting so diagnostics/rollback still have a
        # truthful manifest if the backend refuses to come up.
        lines.append("mkdir -p \"$STATE_DIR\"")
        managed_text = "\n".join(managed) + "\n"
        lines.append(_heredoc(f"managed.{config}", managed_text).rstrip("\n"))
        lines.append(_heredoc("config.json", cfg_json).rstrip("\n"))
        lines.append("printf '%s\\n' " + sh_quote(cfg.backend) + " > \"$STATE_DIR/backend\"")
    lines.append("/etc/init.d/$SERVICE restart")
    lines.append("echo \"multiwan: applied backend=" + cfg.backend + " config=" + config + "\"")
    return "\n".join(lines) + "\n"


def render_rollback_script(backend: str) -> str:
    """Restore the previous backend config (or the original pre-Conwrt one)."""
    if backend not in BACKENDS:
        raise ValueError(f"unknown backend {backend!r}")
    config = backend_config(backend)
    service = backend_service(backend)
    lines = [
        "#!/bin/sh",
        f"# conwrt multiwan rollback — backend={backend}",
        "set -e",
        "STATE_DIR=/etc/conwrt/multiwan",
        f"CONFIG={config}",
        f"SERVICE={service}",
        "BACKUP_DIR=\"$STATE_DIR/backup\"",
        "if [ -f \"$BACKUP_DIR/$CONFIG.last\" ]; then",
        "  SRC=\"$BACKUP_DIR/$CONFIG.last\"",
        "elif [ -f \"$BACKUP_DIR/$CONFIG.orig\" ]; then",
        "  SRC=\"$BACKUP_DIR/$CONFIG.orig\"",
        "else",
        "  echo 'multiwan: no backup available for rollback' >&2; exit 1",
        "fi",
        "uci revert \"$CONFIG\" >/dev/null 2>&1 || true",
        "cp \"$SRC\" \"/etc/config/$CONFIG\"",
        "if [ -f \"$BACKUP_DIR/managed.$CONFIG.last\" ]; then",
        "  cp \"$BACKUP_DIR/managed.$CONFIG.last\" \"$STATE_DIR/managed.$CONFIG\"",
        "else",
        "  rm -f \"$STATE_DIR/managed.$CONFIG\"",
        "fi",
        "if [ -f \"/etc/init.d/$SERVICE\" ]; then",
        "  /etc/init.d/$SERVICE enable >/dev/null 2>&1 || true",
        "  /etc/init.d/$SERVICE restart || true",
        "fi",
        "echo \"multiwan: rolled back $CONFIG from $SRC\"",
    ]
    return "\n".join(lines) + "\n"


def render_policy_script(cfg: MultiWANConfig, policy: str) -> str:
    """Render a fast runtime policy switch for the managed rules.

    Only the managed rule sections' policy option is changed; the rest of the
    backend configuration (uplinks, trackers, members) is left untouched. The
    service is restarted (mwan3/mwan4 do not expose a separate rule-only reload
    command), which is a no-reboot operation.
    """
    cfg.validate()
    new_cfg = None
    from .model import with_active_policy
    new_cfg = with_active_policy(cfg, policy)
    config = backend_config(cfg.backend)
    service = backend_service(cfg.backend)
    policy_option = "use_strategy" if cfg.backend == "mwan4" else "use_policy"
    rules = new_cfg.default_rules()
    cfg_json = render_config_json(new_cfg)
    lines = [
        "#!/bin/sh",
        f"# conwrt multiwan policy switch — backend={cfg.backend} policy={policy}",
        "set -e",
        "STATE_DIR=/etc/conwrt/multiwan",
        f"CONFIG={config}",
        f"SERVICE={service}",
        "[ -f \"$STATE_DIR/backend\" ] || { echo 'multiwan: not managed by conwrt' >&2; exit 1; }",
        "uci revert \"$CONFIG\" >/dev/null 2>&1 || true",
    ]
    for rule in rules:
        lines.append(
            f"uci set {config}.{rule.name}.{policy_option}=" + sh_quote(policy)
        )
    lines += [
        "uci commit \"$CONFIG\"",
        _heredoc("config.json", cfg_json).rstrip("\n"),
        "/etc/init.d/$SERVICE restart",
        f"echo \"multiwan: active policy switched to {policy} (backend={cfg.backend})\"",
    ]
    return "\n".join(lines) + "\n"
