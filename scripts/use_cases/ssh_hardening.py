"""ssh-hardening — Optional Dropbear SSH hardening beyond core key/password setup."""
from __future__ import annotations

from typing import Any

from profile.ops import Comment, Op, ServiceAction, ShellCommand, UciCommit, UciSet, render_shell

from . import ParamDef, UseCase, register


LEFT_AS_IS = (
    "ssh-hardening: password login left as it is - this plan puts no SSH key on "
    "the unit, and with password login off nobody could get in. Configure an "
    "SSH key ([ssh] key, or --ssh-key) and run again to turn it off."
)


def _resolve_params(params: dict[str, Any]) -> dict[str, Any]:
    # None leaves both settings exactly as they are. The plan builder asks for
    # that when it puts no SSH key on the unit (UseCase.disables_password_auth):
    # off would leave the unit with neither door open - with password login
    # refused, dropbear's blank-password `none` login is refused as well - and
    # on would give a key-only unit its password login back (#155).
    disable = params.get("disable_password_auth", True)
    password_auth = None if disable is None else ("off" if disable else "on")
    idle_timeout = params.get("idle_timeout", 300)
    max_auth_tries = params.get("max_auth_tries", 3)
    port = params.get("port", 22)
    gateway_ports = "no" if params.get("restrict_gateway_ports", True) else "yes"
    return {
        "password_auth": password_auth,
        "root_password_auth": password_auth,
        "idle_timeout": idle_timeout,
        "max_auth_tries": max_auth_tries,
        "port": port,
        "gateway_ports": gateway_ports,
    }


def _build_ssh_hardening_ops(params: dict[str, Any]) -> list[Op]:
    r = _resolve_params(params)
    settings = {
        "PasswordAuth": r["password_auth"],
        "RootPasswordAuth": r["root_password_auth"],
        "Port": str(r["port"]),
        "IdleTimeout": str(r["idle_timeout"]),
        "MaxAuthTries": str(r["max_auth_tries"]),
        "GatewayPorts": r["gateway_ports"],
    }
    ops: list[Op] = [Comment(text="--- SSH hardening ---")]
    if r["password_auth"] is None:
        ops.append(Comment(text=LEFT_AS_IS))
    ops += [
        UciSet(config="dropbear", section="@dropbear[0]",
               values={name: value for name, value in settings.items() if value is not None}),
        UciCommit(config="dropbear"),
        ServiceAction(name="dropbear", action="restart"),
        ShellCommand(
            command="echo \"SSH hardened: "
                    f"password_auth={r['password_auth'] or 'as it is'} "
                    f"idle={r['idle_timeout']}s max_tries={r['max_auth_tries']} port={r['port']}\""
        ),
    ]
    return ops


register(UseCase(
    name="ssh-hardening",
    description="Optional Dropbear hardening: disable password auth, idle timeout, rate limit",
    packages=[],
    packages_remove=[],
    params={
        "disable_password_auth": ParamDef(type=bool, default=True,
            description="Disable password authentication (key-only)"),
        "idle_timeout": ParamDef(type=int, default=300,
            description="Idle disconnect timeout in seconds (0 = no timeout)"),
        "max_auth_tries": ParamDef(type=int, default=3,
            description="Max authentication attempts per connection"),
        "port": ParamDef(type=int, default=22,
            description="SSH listen port"),
        "restrict_gateway_ports": ParamDef(type=bool, default=True,
            description="Restrict GatewayPorts to loopback binding — forwarded ports do not bind non-loopback addresses (does NOT disable -R remote forwarding)"),
    },
    build_configure=lambda p: render_shell(_build_ssh_hardening_ops(p)),
    build_configure_ops=_build_ssh_hardening_ops,
    test_status="tested",
    tested_notes="ops unit tests, UciSet validation",
    requires_capabilities=[],
    disables_password_auth=True,
))
