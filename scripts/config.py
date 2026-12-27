"""conwrt project configuration loader.

Reads config.toml from the project root. Falls back gracefully when absent
(returns defaults so scripts work without a config file).

Usage:
    from config import load_config

    cfg = load_config()
    if cfg.ssh_public_key_text:
        print(cfg.ssh_public_key_text)
    if cfg.wifi_sta:
        print(cfg.wifi_sta.ssid)
"""

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_CONFIG_PATH = _PROJECT_ROOT / "config.toml"
_DATA_DIR = _PROJECT_ROOT / "data"

_VALID_ENCRYPTIONS = {"psk2", "psk3", "sae", "none"}
_VALID_BANDS = {"2.4ghz", "5ghz", "5ghz-low", "5ghz-high"}

# [password] mode: "random" (the default), "key-only" (the operator's opt-out:
# no root password is baked or set), or the literal password itself. A word
# that means "no password" is key-only too. Until 2026-12-11 ``mode = "none"``
# set the root password to the literal string "none" on every unit flashed or
# configured with such a config — and the repository's own test configs wrote
# exactly that, meaning "no password". A root password is never that word.
KEY_ONLY_MODES = frozenset({
    "key-only", "none", "null", "nil", "no", "off", "false", "disabled", "unset",
})


@dataclass
class UseCaseConfig:
    name: str
    params: dict = field(default_factory=dict)


@dataclass
class WifiSTAConfig:
    band: str = "2.4ghz"
    ssid: str = ""
    encryption: str = "psk2"
    key: str = ""


@dataclass
class WifiAPConfig:
    band: str = "2.4ghz"
    ssid: str = ""
    encryption: str = "psk2"
    key: str = ""
    channel: str = "auto"


@dataclass
class WireguardConfig:
    registration_server: str = ""
    wg_interface: str = "wg0"


@dataclass
class LabgridConfig:
    """Optional [labgrid] section — the persistent form of the bench-backend
    switch (scripts/bench_session.py). Absent section = no labgrid anywhere;
    labgrid is only selected when enabled=true. exporter_host is the ssh alias
    of the labgrid exporter (where loopback-bound serial bridges live) — used
    by bench_doctor's bridge probes, not by the session backends."""
    coordinator: str = ""
    enabled: bool = False
    exporter_host: str = ""


@dataclass
class KmsConfig:
    """Optional [kms] section — where conwrt asks the fleet key service for a
    device's keys (conwrt/kms.py: `conwrt fleet-derive`, and the
    `secret://kms/<id>/<purpose>` references a plan carries). The environment
    wins over it, one setting at a time: CONWRT_KMS_SSH_TARGET over
    ssh_target, CONWRT_KMS_IDENTITY over identity. Absent section and unset
    variables = no endpoint: a command that needs one says which is missing.
    ssh_target is `user@host`; identity the path of the private key the
    service accepts — a path, never the key itself."""
    ssh_target: str = ""
    identity: str = ""


@dataclass
class ConwrtConfig:
    ssh_public_key_text: str = ""
    ssh_public_key_path: str = ""
    ssh_private_key_path: str = ""
    ssh_all_keys: list[str] = field(default_factory=list)
    extra_packages: list[str] = field(default_factory=list)
    password_mode: str = "random"
    lan_ip: str = ""
    wan_ssh: bool = False
    # Opt-in TOFB image feature (#228, ADR-0013): bake the first-boot
    # enrollment service into ASU builds. Off by default — images without
    # it are byte-identical to pre-TOFB builds.
    tofb: bool = False
    country_code: str = "DE"
    mgmt_wifi: bool = False
    mgmt_wifi_txpower: Optional[int] = None
    wifi_sta: Optional[WifiSTAConfig] = None
    wifi_aps: list[WifiAPConfig] = field(default_factory=list)
    wireguard: Optional[WireguardConfig] = None
    labgrid: Optional[LabgridConfig] = None
    # The fleet key service's endpoint (conwrt/kms.py): empty until the
    # operator names one, here or in the environment.
    kms: KmsConfig = field(default_factory=KmsConfig)
    use_cases: list[UseCaseConfig] = field(default_factory=list)
    hostname: str = ""
    wifi_disable: bool = False
    lan_ip_mode: str = "mac-hash"      # "mac-hash" (derive from MAC, default) or "static" (use cfg.lan_ip)
    hostname_pattern: str = "static"   # "static", "model_mac", "model_seq"
    # Rogue-DHCP discipline (#155): fresh OpenWrt runs a DHCP server on
    # br-lan by default — the class that poisoned the house LAN twice
    # (AGENTS.md) and was armed on the 2026-10-12 x1860 recovery unit.
    # Default ON: builds/flashes suppress it; isolated-DUT tests that NEED
    # a DHCP server opt out explicitly (network.disable_lan_dhcp = false).
    disable_lan_dhcp: bool = True

    @property
    def wifi_ap(self) -> Optional[WifiAPConfig]:
        return self.wifi_aps[0] if self.wifi_aps else None

    @property
    def password_is_random(self) -> bool:
        return self.password_mode == "random"

    @property
    def password_is_key_only(self) -> bool:
        return str(self.password_mode).strip().lower() in KEY_ONLY_MODES

    @property
    def password_literal(self) -> Optional[str]:
        if self.password_is_random or self.password_is_key_only:
            return None
        return self.password_mode


def strip_key_comment(key_text: str) -> str:
    """Reduce an SSH public key to "<type> <blob>", dropping the user@host comment.

    Canonical implementation shared by profile.builder and firmware-manager so no
    personal data leaks into metadata or first-boot defaults scripts.
    """
    parts = key_text.strip().split()
    if len(parts) >= 2:
        return f"{parts[0]} {parts[1]}"
    return key_text.strip()


# Backward-compatible private alias (still imported by some call sites).
_strip_key_comment = strip_key_comment


def read_ssh_pubkey(path: str) -> tuple[str, str]:
    """Read a public-key file and return (comment-stripped key, source filename)."""
    key_path = Path(path).expanduser()
    raw = key_path.read_text().strip()
    return strip_key_comment(raw), key_path.name


def _is_inline_key(value: str) -> bool:
    return value.strip().startswith("ssh-")


def _assert_public_key(path_or_text: str) -> None:
    if "PRIVATE KEY" in path_or_text:
        raise ValueError(
            "[ssh].key appears to contain a private key. "
            "Only public keys are accepted — use the .pub file or inline public key text."
        )
    p = Path(path_or_text).expanduser()
    if p.is_file() and "PRIVATE KEY" in p.read_text():
        raise ValueError(
            f"[ssh].key points to a private key file: {p}. "
            "Only public key files (.pub) are accepted."
        )


def _resolve_private_from_public(pub_path: str) -> str:
    if pub_path.endswith(".pub"):
        return pub_path[:-4]
    return pub_path


def _detect_home_private_key() -> str:
    for candidate in ["~/.ssh/id_ed25519", "~/.ssh/id_rsa"]:
        p = Path(candidate).expanduser()
        if p.is_file():
            return str(p)
    return ""


def _resolve_ssh(raw_key_value: str) -> tuple[str, str, str]:
    """Resolve the [ssh].key field into (public_key_text, public_key_path, private_key_path)."""
    if not raw_key_value:
        return "", "", _detect_home_private_key()

    _assert_public_key(raw_key_value)

    if _is_inline_key(raw_key_value):
        pub_text = _strip_key_comment(raw_key_value)
        _DATA_DIR.mkdir(parents=True, exist_ok=True)
        pub_file = _DATA_DIR / ".inline-ssh-key.pub"
        pub_file.write_text(pub_text + "\n")
        pub_path = str(pub_file)
        priv_path = _detect_home_private_key()
        return pub_text, pub_path, priv_path

    pub_path = str(Path(raw_key_value).expanduser().resolve())
    pub_text = _strip_key_comment(Path(pub_path).read_text().strip())
    priv_path = _resolve_private_from_public(pub_path)
    if not Path(priv_path).is_file():
        priv_path = _detect_home_private_key()
    return pub_text, pub_path, priv_path


def _parse_wifi_sta(table: dict) -> WifiSTAConfig:
    band = table.get("band", "2.4ghz").lower()
    if band not in _VALID_BANDS:
        raise ValueError(f"[network.sta] invalid band '{band}', expected one of: {', '.join(sorted(_VALID_BANDS))}")
    encryption = table.get("encryption", "psk2").lower()
    if encryption not in _VALID_ENCRYPTIONS:
        raise ValueError(f"[network.sta] invalid encryption '{encryption}', expected one of: {', '.join(sorted(_VALID_ENCRYPTIONS))}")
    if not table.get("ssid"):
        raise ValueError("[network.sta] ssid is required")
    return WifiSTAConfig(
        band=band,
        ssid=table["ssid"],
        encryption=encryption,
        key=table.get("key", ""),
    )


def _parse_wifi_ap(table: dict) -> WifiAPConfig:
    band = table.get("band", "2.4ghz").lower()
    if band not in _VALID_BANDS:
        raise ValueError(f"[network.ap] invalid band '{band}', expected one of: {', '.join(sorted(_VALID_BANDS))}")
    encryption = table.get("encryption", "psk2").lower()
    if encryption not in _VALID_ENCRYPTIONS:
        raise ValueError(f"[network.ap] invalid encryption '{encryption}', expected one of: {', '.join(sorted(_VALID_ENCRYPTIONS))}")
    if not table.get("ssid"):
        raise ValueError("[network.ap] ssid is required")
    return WifiAPConfig(
        band=band,
        ssid=table["ssid"],
        encryption=encryption,
        key=table.get("key", ""),
        channel=table.get("channel", "auto"),
    )


def _resolve_all_keys(raw_values: list[str]) -> list[str]:
    """Resolve a list of key specs (inline or paths) into stripped public key texts."""
    resolved = []
    for val in raw_values:
        if not val or not val.strip():
            continue
        if _is_inline_key(val):
            resolved.append(_strip_key_comment(val))
        else:
            pub_path = Path(val).expanduser().resolve()
            if pub_path.is_file():
                resolved.append(_strip_key_comment(pub_path.read_text().strip()))
    return resolved


def _parse_kms(table: object) -> KmsConfig:
    if not isinstance(table, dict):
        raise ValueError("[kms] must be a table with ssh_target and identity")
    return KmsConfig(
        ssh_target=str(table.get("ssh_target", "") or "").strip(),
        identity=str(table.get("identity", "") or "").strip(),
    )


def load_kms_config(path: Optional[Path] = None) -> KmsConfig:
    """The ``[kms]`` section alone — all the key service client needs — from
    the same file ``load_config`` reads, without the rest: no other section
    is interpreted, so nothing else in a broken profile is raised here and
    no inline SSH key is written anywhere. A missing file is no section."""
    config_path = path or Path(os.environ.get("CONWRT_CONFIG") or _CONFIG_PATH)
    if not config_path.is_file() or tomllib is None:
        return KmsConfig()
    with open(config_path, "rb") as f:
        raw = tomllib.load(f)
    return _parse_kms(raw.get("kms", {}))


def load_config(path: Optional[Path] = None) -> ConwrtConfig:
    """Load and validate config.toml. Returns defaults when file is missing."""
    config_path = path or Path(os.environ.get("CONWRT_CONFIG") or _CONFIG_PATH)

    if not config_path.is_file():
        return ConwrtConfig(
            ssh_private_key_path=_detect_home_private_key(),
        )

    if tomllib is None:
        print("WARNING: config.toml found but no TOML parser available. "
              "Install tomli: pip install tomli", file=sys.stderr)
        return ConwrtConfig(
            ssh_private_key_path=_detect_home_private_key(),
        )

    with open(config_path, "rb") as f:
        raw = tomllib.load(f)

    ssh_section = raw.get("ssh", {})
    asu_section = raw.get("asu", {})
    password_section = raw.get("password", {})
    network_section = raw.get("network", {})

    raw_keys = ssh_section.get("keys", [])
    if isinstance(raw_keys, str):
        raw_keys = [raw_keys]

    if raw_keys:
        all_keys = _resolve_all_keys(raw_keys)
        pub_text = all_keys[0] if all_keys else ""
        first_spec = raw_keys[0] if raw_keys else ""
        _, pub_path, priv_path = _resolve_ssh(first_spec)
    else:
        pub_text, pub_path, priv_path = _resolve_ssh(ssh_section.get("key", ""))
        all_keys = [pub_text] if pub_text else []

    password_mode = password_section.get("mode", "random")
    extra_packages = asu_section.get("extra_packages", [])
    if isinstance(extra_packages, str):
        extra_packages = [extra_packages]
    extra_packages = [pkg for pkg in extra_packages if isinstance(pkg, str) and pkg.strip()]

    wifi_sta = None
    if "sta" in network_section:
        wifi_sta = _parse_wifi_sta(network_section["sta"])

    wifi_aps: list[WifiAPConfig] = []
    if isinstance(network_section.get("ap"), list):
        for ap_table in network_section["ap"]:
            wifi_aps.append(_parse_wifi_ap(ap_table))
    elif "ap" in network_section:
        wifi_aps.append(_parse_wifi_ap(network_section["ap"]))

    uc_section = raw.get("use_cases", {})
    uc_enabled = uc_section.get("enabled", [])
    if isinstance(uc_enabled, str):
        uc_enabled = [uc_enabled]
    use_cases_list: list[UseCaseConfig] = []
    for uc_name in uc_enabled:
        uc_params = uc_section.get(uc_name, {})
        if not isinstance(uc_params, dict):
            uc_params = {}
        use_cases_list.append(UseCaseConfig(name=uc_name, params=uc_params))

    wg_section = raw.get("wireguard", {})
    wg_cfg = None
    if wg_section.get("registration_server"):
        wg_cfg = WireguardConfig(
            registration_server=wg_section.get("registration_server", ""),
            wg_interface=wg_section.get("wg_interface", "wg0"),
        )

    lg_section = raw.get("labgrid", {})
    lg_cfg = None
    if lg_section:
        lg_cfg = LabgridConfig(
            coordinator=str(lg_section.get("coordinator", "")),
            enabled=bool(lg_section.get("enabled", False)),
            exporter_host=str(lg_section.get("exporter_host", "")),
        )

    kms_section = raw.get("kms", {})
    kms_cfg = _parse_kms(kms_section)

    cfg = ConwrtConfig(
        ssh_public_key_text=pub_text,
        ssh_public_key_path=pub_path,
        ssh_private_key_path=priv_path,
        ssh_all_keys=all_keys,
        extra_packages=extra_packages,
        password_mode=password_mode,
        lan_ip=network_section.get("lan_ip", ""),
        wan_ssh=network_section.get("wan_ssh", False),
        tofb=network_section.get("tofb", False),
        country_code=network_section.get("country_code", "DE"),
        mgmt_wifi=network_section.get("mgmt_wifi", False),
        mgmt_wifi_txpower=network_section.get("mgmt_wifi_txpower"),
        disable_lan_dhcp=network_section.get("disable_lan_dhcp", True),
        wifi_sta=wifi_sta,
        wifi_aps=wifi_aps,
        wireguard=wg_cfg,
        labgrid=lg_cfg,
        kms=kms_cfg,
        use_cases=use_cases_list,
        hostname=raw.get("device", {}).get("hostname", ""),
        wifi_disable=raw.get("device", {}).get("wifi_disable", False),
        lan_ip_mode=network_section.get("lan_ip_mode")
                     or raw.get("device", {}).get("lan_ip_mode", "mac-hash"),
        hostname_pattern=raw.get("device", {}).get("hostname_pattern", "static"),
    )
    literal = cfg.password_literal
    from profile.plan import KmsReferenceError, is_secret_reference
    if literal and is_secret_reference(literal):
        # One guard for every path that reads the profile: a `secret://`
        # reference is not a password — the root password does not come
        # from the key service yet (fleet identity v3), and a reference of
        # another scheme is resolved nowhere here. Read as a password, it
        # would be baked into an image, or set on the unit and written to
        # the credentials file.
        raise KmsReferenceError(
            "[password] mode: the root password cannot be a key service reference yet "
            "(secret://kms/<id>/root_pw is fleet identity v3, not built), nor a value of "
            "any other secret:// scheme; give the password itself, or `random` or `key-only`"
        )
    if cfg.password_is_key_only and cfg.password_mode != "key-only":
        # Said once, where the file is read: the word was a root password once.
        print(f'WARNING: [password] mode = "{password_mode}" in {config_path} is read as '
              '"key-only": no root password is baked or set. (Before 2026-12-11 it set '
              "the root password to that literal word; a unit flashed or configured with "
              "it then still has it — set a new one with `conwrt configure --password …`.)",
              file=sys.stderr)
    return cfg
