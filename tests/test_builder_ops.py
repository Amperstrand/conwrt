from config import ConwrtConfig, UseCaseConfig
from profile import build_plan
from profile.ops import ShellCommand, UciCommit, UciSet, render_shell, render_ubus
from profile.plan import StepKind


class TestBuilderInlineOps:
    def test_dhcp_disable_step_has_ops(self):
        cfg = ConwrtConfig()
        plan = build_plan(cfg, mode="post_install", disable_dhcp=True)
        steps = [s for s in plan.steps if s.kind == StepKind.DHCP_DISABLE]
        assert len(steps) == 1
        step = steps[0]
        assert len(step.ops) == 2
        assert isinstance(step.ops[0], UciSet)
        assert step.ops[0].config == "dhcp"
        # conwrt#307: the rogue-DHCP triple — ignore alone left odhcpd
        # advertising RA/DHCPv6 on the shared segment.
        assert step.ops[0].values == {
            "ignore": "1", "ra": "disabled", "dhcpv6": "disabled"}
        assert isinstance(step.ops[1], UciCommit)

    def test_static_hostname_step_has_ops(self):
        cfg = ConwrtConfig(hostname="my-router")
        plan = build_plan(cfg, mode="post_install")
        steps = [s for s in plan.steps if s.kind == StepKind.HOSTNAME]
        assert len(steps) == 1
        step = steps[0]
        assert len(step.ops) == 2
        assert isinstance(step.ops[0], UciSet)
        assert step.ops[0].values["hostname"] == "my-router"
        assert isinstance(step.ops[1], UciCommit)

    def test_mac_hash_hostname_step_has_ops(self):
        cfg = ConwrtConfig(hostname_pattern="model_mac")
        plan = build_plan(cfg, mode="post_install", model_id="asus-lyra-map-ac2200")
        steps = [s for s in plan.steps if s.kind == StepKind.HOSTNAME]
        assert len(steps) == 1
        step = steps[0]
        assert all(isinstance(op, ShellCommand) for op in step.ops)
        rendered = render_shell(step.ops)
        assert "uci set system.@system[0].hostname" in rendered
        assert "uci commit system" in rendered

    def test_ssh_key_step_has_ops(self):
        cfg = ConwrtConfig()
        plan = build_plan(cfg, mode="post_install", ssh_key_path=None)
        steps = [s for s in plan.steps if s.kind == StepKind.SSH_KEY]
        assert len(steps) == 0

    def test_password_step_has_ops(self):
        cfg = ConwrtConfig()
        plan = build_plan(cfg, mode="post_install", password="secret")
        steps = [s for s in plan.steps if s.kind == StepKind.PASSWORD]
        assert len(steps) == 1
        step = steps[0]
        assert len(step.ops) == 1
        assert isinstance(step.ops[0], ShellCommand)
        assert "passwd root" in step.ops[0].command

    def test_wan_ssh_step_has_ops(self):
        cfg = ConwrtConfig()
        plan = build_plan(cfg, mode="post_install", wan_ssh=True)
        steps = [s for s in plan.steps if s.kind == StepKind.WAN_SSH]
        assert len(steps) == 1
        step = steps[0]
        assert len(step.ops) == 6
        assert isinstance(step.ops[0], ShellCommand)  # cleanup old anonymous rules
        assert "Allow-SSH-WAN" in step.ops[0].command
        assert isinstance(step.ops[1], ShellCommand)  # uci set firewall.allow_ssh_wan=rule
        assert isinstance(step.ops[2], UciSet)
        assert step.ops[2].config == "firewall"
        assert step.ops[2].section == "allow_ssh_wan"
        assert isinstance(step.ops[3], UciCommit)
        assert isinstance(step.ops[4], UciSet)
        assert step.ops[4].config == "dropbear"
        assert isinstance(step.ops[5], UciCommit)

    def test_cellular_step_has_ops(self):
        cfg = ConwrtConfig()
        plan = build_plan(cfg, mode="post_install", model_capabilities=["cellular"])
        steps = [s for s in plan.steps if s.kind == StepKind.CELLULAR]
        assert len(steps) == 1
        step = steps[0]
        assert len(step.ops) == 2
        assert isinstance(step.ops[0], UciSet)
        assert step.ops[0].values["proto"] == "qmi"
        assert isinstance(step.ops[1], UciCommit)

    def test_lan_ip_step_has_ops(self):
        cfg = ConwrtConfig(lan_ip="192.168.50.1", lan_ip_mode="static")
        plan = build_plan(cfg, mode="post_install")
        steps = [s for s in plan.steps if s.kind == StepKind.LAN_IP]
        assert len(steps) == 1
        step = steps[0]
        assert len(step.ops) == 1
        assert isinstance(step.ops[0], UciSet)
        assert step.ops[0].values["ipaddr"] == "192.168.50.1"

    def test_keep_mode_adds_no_lan_ip_step_of_either_kind(self):
        """#1132: "keep" emits NO address step — not static, not mac-hash —
        even when a static lan_ip is configured. The flash dispatcher's
        --keep-config path relies on this: a unit whose configuration is
        kept owns its address already."""
        cfg = ConwrtConfig(lan_ip="192.168.50.1", lan_ip_mode="keep")
        plan = build_plan(cfg, mode="post_install", model_id="asus-lyra-map-ac2200")
        kinds = [s.kind for s in plan.steps]
        assert StepKind.LAN_IP not in kinds
        assert StepKind.LAN_IP_MAC_HASH not in kinds


    def test_mac_hash_ip_step_has_ops(self):
        cfg = ConwrtConfig(lan_ip_mode="mac-hash")
        plan = build_plan(cfg, mode="post_install", model_id="asus-lyra-map-ac2200")
        steps = [s for s in plan.steps if s.kind == StepKind.LAN_IP_MAC_HASH]
        assert len(steps) == 1
        step = steps[0]
        assert all(isinstance(op, ShellCommand) for op in step.ops)
        rendered = render_shell(step.ops)
        assert "sha256sum" in rendered
        assert "uci set network.lan.ipaddr" in rendered


class TestBuilderUseCaseOps:
    def test_use_case_step_has_ops(self):
        cfg = ConwrtConfig(
            use_cases=[UseCaseConfig(name="sqm", params={"download_kbps": 50000, "upload_kbps": 10000})],
        )
        plan = build_plan(cfg, mode="post_install")
        uc_steps = [s for s in plan.steps if s.kind == StepKind.USE_CASE and s.use_case_name == "sqm"]
        assert len(uc_steps) == 1
        step = uc_steps[0]
        assert len(step.ops) > 0

    def test_use_case_ops_render_to_shell(self):
        cfg = ConwrtConfig(
            use_cases=[UseCaseConfig(name="ssh-hardening")],
        )
        plan = build_plan(cfg, mode="post_install")
        uc_steps = [s for s in plan.steps if s.kind == StepKind.USE_CASE and s.use_case_name == "ssh-hardening"]
        assert len(uc_steps) == 1
        rendered = render_shell(uc_steps[0].ops)
        assert "uci set dropbear" in rendered
        assert "uci commit dropbear" in rendered

    def test_ssh_hardening_without_a_key_leaves_password_login_alone(self):
        """The use case turns password login off. With no SSH key in the plan
        that would leave nobody a way in — in every mode, on both transports."""
        cfg = ConwrtConfig(use_cases=[UseCaseConfig(name="ssh-hardening")])
        for mode in ("post_install", "asu_build", "preview"):
            plan = build_plan(cfg, mode=mode)
            (step,) = [s for s in plan.steps
                       if s.kind == StepKind.USE_CASE and s.use_case_name == "ssh-hardening"]
            rendered = render_shell(step.ops)
            assert "PasswordAuth" not in rendered, mode
            assert "RootPasswordAuth" not in rendered, mode
            assert "ssh-hardening: password login left as it is" in rendered, mode
            assert "password_auth=as it is" in rendered, mode
            # the rest of the hardening still applies
            assert "MaxAuthTries='3'" in rendered and "uci commit dropbear" in rendered, mode
            values = [c.params["values"] for c in render_ubus(step.ops) if c.method == "set"]
            assert all("PasswordAuth" not in v for v in values), mode
        assert "PasswordAuth" not in step.firstboot_script
        assert "PasswordAuth" not in step.configure_script

    def test_ssh_hardening_with_a_key_disables_password_login(self):
        cfg = ConwrtConfig(ssh_public_key_text="ssh-ed25519 KEYBODY user@host",
                           use_cases=[UseCaseConfig(name="ssh-hardening")])
        plan = build_plan(cfg, mode="post_install")
        kinds = [s.kind for s in plan.steps]
        assert kinds.index(StepKind.SSH_KEY) < kinds.index(StepKind.USE_CASE)
        (step,) = [s for s in plan.steps
                   if s.kind == StepKind.USE_CASE and s.use_case_name == "ssh-hardening"]
        rendered = render_shell(step.ops)
        assert "PasswordAuth='off'" in rendered and "RootPasswordAuth='off'" in rendered
        assert "left as it is" not in rendered

    def test_ssh_hardening_keeps_an_explicit_choice_with_a_key_only(self):
        """`disable_password_auth = false` turns password login back on; with
        no key in the plan that is left alone as well (a key-only unit keeps
        its hardening)."""
        cfg = ConwrtConfig(use_cases=[
            UseCaseConfig(name="ssh-hardening", params={"disable_password_auth": False})])
        (step,) = [s for s in build_plan(cfg, mode="post_install").steps
                   if s.kind == StepKind.USE_CASE and s.use_case_name == "ssh-hardening"]
        assert "PasswordAuth='on'" not in render_shell(step.ops)

    def test_tether_use_case_has_ops(self):
        cfg = ConwrtConfig(
            use_cases=[UseCaseConfig(name="tether-android-adb")],
        )
        plan = build_plan(cfg, mode="asu_build", model_capabilities=["usb"])
        uc_steps = [s for s in plan.steps if s.kind == StepKind.USE_CASE and s.use_case_name == "tether-android-adb"]
        assert len(uc_steps) == 1
        assert len(uc_steps[0].ops) > 0

    def test_unknown_use_case_has_empty_ops(self):
        cfg = ConwrtConfig(
            use_cases=[UseCaseConfig(name="nonexistent")],
        )
        plan = build_plan(cfg, mode="post_install")
        uc_steps = [s for s in plan.steps if s.kind == StepKind.USE_CASE]
        assert len(uc_steps) == 1
        assert uc_steps[0].ops == []
        assert "unknown" in uc_steps[0].skipped_reason
