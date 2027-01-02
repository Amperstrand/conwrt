SHELL := /bin/bash
SCRIPTS_DIR := scripts
SCHEMAS_DIR := schemas

.PHONY: help lint typecheck validate-schemas validate-models check-pins gen-status ucode-gate init run-step redact validate commit-run test check-bats test-live smoke ci ipk clean integration bench e2e labgrid-check labgrid-test MODEL ?= RELEASE detect flash flash-uboot source-image recovery sta rust-ci rust-test rust-nostd-parity openwrt-toolchain-check esim-check esim-gates esim-gates-dry-run esim-cold-reset esim-preflight esim-dp-reach esim-relay esim-bogus-proof esim-tests ecm-check ecm-wan ecm-status ecm-rollback nr7101-storage-report nr7101-image-size-check nr7101-image-budget nr7101-image-tests phone-uplink-tests phone-uplink-check phone-uplink-status phone-uplink-probe phone-uplink-world sta-diagnose sta-tests rsim-status rsim-key rsim-check nr7101-hw-tests cross-check-mips

# Modem section name for the rsim targets.
MODEM ?= wwmodem_auto

help: ## Show this help
	@echo "Usage: make [target] [ARGS='...']"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

lint: ## Run ruff, severity-gated shellcheck (when installed), and shell syntax checks
	@echo "Running ruff..."
	@ruff check scripts tests tools
	@echo "Running shellcheck (severity=error) over scripts/ + recipes/ + tests/smoke.sh + tools/nadanada/ + ansible role scripts..."
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck --severity=error $(SCRIPTS_DIR)/*.sh $(SCRIPTS_DIR)/lib/*.sh $(SCRIPTS_DIR)/conwrt-lite/lib/*.sh recipes/*/*.sh recipes/*/*/*.sh tests/smoke.sh tools/nadanada/*.sh 2>/dev/null \
			|| { echo "FAIL: shellcheck findings at severity=error (see above)"; exit 1; }; \
		ROLE_SH="$$(grep -l '^#!.*sh' ansible/roles/*/files/* 2>/dev/null || true)"; \
		if [ -n "$$ROLE_SH" ]; then \
			shellcheck --severity=error -s dash $$ROLE_SH 2>/dev/null \
				|| { echo "FAIL: shellcheck findings at severity=error in ansible role scripts (see above)"; exit 1; }; \
		fi; \
		echo "  OK: no severity=error findings"; \
	else \
		echo "  SKIP: shellcheck not installed (CI installs it; local boxes may not have it)"; \
	fi
	@echo "Linting shell scripts (scripts/ with bash -n; tools/nadanada/ with the shell each one names)..."
	@FAIL=0; \
	for f in $(SCRIPTS_DIR)/*.sh $(SCRIPTS_DIR)/lib/*.sh; do \
		if [ -f "$$f" ]; then \
			if ! bash -n "$$f"; then \
				echo "FAIL: $$f"; \
				FAIL=1; \
			else \
				echo "  OK: $$f"; \
			fi; \
		fi; \
	done; \
	for f in tools/nadanada/*.sh; do \
		case "$$(head -n 1 "$$f")" in *bash*) sh=bash ;; *) sh=sh ;; esac; \
		if ! "$$sh" -n "$$f"; then \
			echo "FAIL: $$f ($$sh -n)"; \
			FAIL=1; \
		else \
			echo "  OK: $$f ($$sh -n)"; \
		fi; \
	done; \
	if [ "$$FAIL" -ne 0 ]; then exit 1; fi

typecheck: ## Run Python static type checking
	@python3 -m pyright scripts tests

validate-schemas: ## Compile all JSON schemas with ajv-cli@5
	@echo "Validating schemas..."
	@FAIL=0; \
	for s in $(SCHEMAS_DIR)/*.schema.json; do \
		if ! npx -y ajv-cli@5 compile -s "$$s"; then \
			echo "FAIL: $$s"; \
			FAIL=1; \
		else \
			echo "  OK: $$s"; \
		fi; \
	done; \
	if [ "$$FAIL" -ne 0 ]; then exit 1; fi

gen-status: ## Regenerate the README's self-documenting test-status block
	python3 scripts/gen_status.py

check-pins: ## OpenWrt version-pin audit (SSOT layering: docs/version-pins-ssot.md)
	python3 scripts/check_version_pins.py

ucode-gate: ## Compile every tracked .uc with the PINNED interpreter of the minimum supported release, 25.12.7 (ADR-0017; builds ~/.cache/conwrt-ucode-toolchain on first use)
	@$(SCRIPTS_DIR)/ucode-toolchain.sh gate

validate-models: ## Validate all models/*.json against schemas/model.schema.json
	@python3 scripts/validate_models.py

init: ## Initialize a new run (wraps scripts/init-run.sh)
	@echo "Initializing run..."
	@$(SCRIPTS_DIR)/init-run.sh $(ARGS)
## Usage: make init ARGS="--target 192.168.1.1 --operator alice"

run-step: ## Execute a step (wraps scripts/run-step.sh)
	@echo "Running step..."
	@$(SCRIPTS_DIR)/run-step.sh $(ARGS)
## Usage: make run-step ARGS="--run-id <id> --step <step>"

redact: ## Redact run output (wraps scripts/redact-output.sh)
	@echo "Redacting output..."
	@$(SCRIPTS_DIR)/redact-output.sh $(ARGS)

validate: ## Validate findings JSON (wraps scripts/validate-findings.sh)
	@echo "Validating findings..."
	@$(SCRIPTS_DIR)/validate-findings.sh $(ARGS)

commit-run: ## Commit redacted artifacts (wraps scripts/commit-run.sh)
	@echo "Committing run artifacts..."
	@$(SCRIPTS_DIR)/commit-run.sh $(ARGS)

##
## Device flashing
##

detect: ## Auto-detect the connected router (non-interactive)
	@echo "Auto-detecting connected router..."
	@$(SCRIPTS_DIR)/conwrt.py auto --no-menu $(ARGS)

flash: ## Source the right OpenWrt image for the connected router and flash it
	@$(SCRIPTS_DIR)/conwrt.py flash $(if $(MODEL),--model-id $(MODEL),) $(ARGS)
## Usage: make flash [MODEL=glinet-mt3000] [ARGS="--no-voice"]

flash-uboot: ## Force U-Boot recovery flash (enter U-Boot, then run; MODEL= recommended)
	@$(SCRIPTS_DIR)/conwrt.py flash --force-uboot $(if $(MODEL),--model-id $(MODEL),) $(ARGS)
## Usage: make flash-uboot MODEL=glinet-mt3000

source-image: ## Download + verify the vanilla OpenWrt image only (MODEL= required)
	@if [ -z "$(MODEL)" ]; then \
		echo "Usage: make source-image MODEL=zyxel-nr7101 [RELEASE=25.12.7]"; \
		exit 1; \
	fi
	@cargo run --quiet -p conwrt-cli -- source-image --model-id $(MODEL) $(if $(RELEASE),--release $(RELEASE),) $(ARGS)
## Usage: make source-image MODEL=zyxel-nr7101 RELEASE=25.12.7

recovery: ## Flash a device in recovery mode for any model (MODEL=, optionally IFACE=)
	@$(SCRIPTS_DIR)/flash-recovery.sh "$(MODEL)" "$(IFACE)"
## Usage: make recovery MODEL=glinet-mt3000 IFACE=enp0s31f6

##
## Device configuration
##

sta: ## Connect the router to an upstream WiFi AP as a client (SSID=, KEY=, optional BAND=, ENCRYPTION=, IP=)
	@if [ -z "$(SSID)" ]; then \
		echo "Usage: make sta SSID=UpstreamNetwork KEY=passphrase [BAND=2.4ghz] [ENCRYPTION=psk2] [IP=192.168.1.1]"; \
		exit 1; \
	fi
	@$(SCRIPTS_DIR)/conwrt.py configure --ip $(or $(IP),192.168.1.1) \
		--sta-ssid "$(SSID)" \
		$(if $(KEY),--sta-key "$(KEY)",) \
		$(if $(BAND),--sta-band $(BAND),) \
		$(if $(ENCRYPTION),--sta-encryption $(ENCRYPTION),) \
		$(ARGS)
## Usage: make sta SSID=StarGate KEY=secret BAND=2.4ghz IP=192.168.1.1

test: ## Fast unit tier (~1 min): excludes QEMU-backed integration tests, live API tests, and hardware bench runs
	# hard per-test cap (issue #563): a hung test (one spawns an ssh that
	# never returns on CI runners) must fail RED with its NAME, not hang
	# the job forever and block merges
	# Under an unprivileged user + network namespace where the host allows one
	# (scripts/test-in-namespace.sh probes once, harmlessly); plain, and says so,
	# where it does not. The tier's host guard is on either way (tests/host_guard.py).
	@scripts/test-in-namespace.sh pytest tests -m "not integration and not bench and not live" --timeout=120 --timeout-method=signal
	@scripts/test-in-namespace.sh pytest tests/integration/test_use_cases_dry_run.py -q
	@$(MAKE) smoke
	@$(MAKE) check-bats

test-all: ## Everything `test` runs plus QEMU integration tests inline (KVM hosts only)
	@pytest tests
	@$(MAKE) smoke
	@$(MAKE) check-bats

check-bats: ## Bats shell checks — shared by `test` and `test-all` (CI=true without bats-core FAILS; a local run skips, saying so)
	@if command -v bats >/dev/null 2>&1; then \
		bats tests/*.bats; \
	elif [ "$${CI:-}" = "true" ]; then \
		echo "FAIL: bats-core is not installed and CI=true: tests/*.bats must run in CI, not skip (apt: bats; brew: bats-core; or the bats-core GitHub release)" >&2; \
		exit 1; \
	else \
		echo "bats-core is not installed; skipping bats tests (under CI=true this is an error: install bats-core — apt: bats)"; \
	fi

bg-integration: ## Fire-and-forget: launch the VM suite detached; verdict lands in test-results/history.md
	@mkdir -p test-results
	@setsid bash -c 'make integration >> test-results/bg-integration.log 2>&1; echo "bg-integration exit=$$? $$(date -Is)" >> test-results/bg-integration.log' < /dev/null > /dev/null 2>&1 &
	@echo "integration launched detached — log: test-results/bg-integration.log, verdicts: test-results/history.md"

stability5: ## Fire-and-forget: 5 consecutive integration runs for stability banking
	@mkdir -p test-results
	@setsid bash -c 'for i in 1 2 3 4 5; do echo "=== stability5 RUN $$i $$(date -Is) ===" >> test-results/stability5.log; make integration >> test-results/stability5.log 2>&1 && echo "RUN $$i: PASS" >> test-results/stability5.log || echo "RUN $$i: FAIL" >> test-results/stability5.log; done; echo "stability5 DONE $$(date -Is)" >> test-results/stability5.log' < /dev/null > /dev/null 2>&1 &
	@echo "5× integration launched detached — log: test-results/stability5.log, verdicts: test-results/history.md"

integration: ## Run full QEMU OpenWrt VM integration suite locally (results in test-results/)
	@bash scripts/local-tests.sh integration

bench-vpn: ## VPN technology benchmark on the bench router (env-gated, see tests/bench/conftest.py)
	@CONWRT_BENCH_ROUTER=$${CONWRT_BENCH_ROUTER:-192.168.1.1} \
		python3 -m pytest tests/bench -v -s --timeout=1200

bench: ## Run bufferbloat benchmark against local QEMU VM (results in test-results/)
	@bash scripts/local-tests.sh bench

e2e: ## Run hardware e2e tests (requires CONWRT_DEVICE_IP; results in test-results/)
	@bash scripts/local-tests.sh e2e
smoke: ## End-to-end smoke test
	@if [ ! -f tests/smoke.sh ]; then \
		echo "smoke test not yet created"; \
		exit 0; \
	fi
	@bash tests/smoke.sh

ci: ## Run all hardware-safe CI checks
	@$(MAKE) lint
	@$(MAKE) typecheck
	@$(MAKE) validate-schemas
	@$(MAKE) validate-models
	@$(MAKE) check-pins
	@$(MAKE) test

labgrid-check: ## Offline labgrid cross-check: exporter.yaml vs places.json (no network; CI-safe; NOT part of ci)
	@python3 scripts/bench_doctor.py crosscheck

labgrid-test: ## Run a labgrid pytest with a full evidence bundle (usage: make labgrid-test T=<pytest args> [DH=<dut-host>])
	@python3 scripts/bench_run.py --name bench $(if $(DH),--device-host $(DH),) -- $(T)

test-live: ## Live VPN provider API contract tests (read-only; credential-gated tests need env secrets)
	@pytest tests/live -m live -v

rust-nostd-parity: ## #227: Makefile and rust.yml must list the SAME -p crates for the no_std cross-check (guard + self-test)
	@python3 scripts/rust_nostd_parity.py
	@python3 scripts/rust_nostd_parity.py --self-test

openwrt-toolchain-check: ## Audit scripts/openwrt-toolchain.json rust pins against the live openwrt/packages feed (network) + seeded-drift self-test
	@python3 scripts/sdk_rust_version.py check
	@python3 scripts/sdk_rust_version.py --self-test

rust-ci: ## Rust workspace: fmt + clippy + tests + no_std cross-check (ADR-0011)
	@$(MAKE) --no-print-directory rust-nostd-parity
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace
	rustup target list --installed | grep -q thumbv7em-none-eabihf || rustup target add thumbv7em-none-eabihf
	cargo check -p conwrt-types -p conwrt-core -p conwrt-protocols -p conwrt-agent-proto -p conwrt-agent-io -p conwrt-executor -p conwrt-probe-core -p conwrt-profiles --no-default-features --target thumbv7em-none-eabihf
	cargo check -p conwrt-agent-io --no-default-features --features embassy-net --target thumbv7em-none-eabihf
	cargo check -p conwrt-executor --no-default-features --features embassy-net --target thumbv7em-none-eabihf

cross-check-mips: ## Provision agent for OpenWrt's mipsel_24kc + mips_24kc: `cargo check` on std targets with no 64-bit atomics (pinned nightly + rust-src; CI's MIPS gate)
	@$(SCRIPTS_DIR)/cross-check-mips.sh

parity-check: ## #118: Python(jsonschema) and Rust(types) must agree on corpus + negatives
	@python3 -m pytest tests/test_model_schema_parity.py -q
	@cargo run --quiet -p conwrt-cli -- models --dir models >/dev/null
	@python3 scripts/parity_negative_check.py

rust-test: ## Run Rust workspace tests only
	cargo test --workspace

##
## NR7101 eSIM (Ansible) — see ansible/roles/nr7101_esim/README.md
##
## Every target below wraps ansible/playbooks/nr7101-esim.yml; none of them
## reimplements a gate. HOST= is the only required variable and has no default,
## because a default address is a default unit — the wrong one on a bench with
## several identical boxes. Inventory lives at ansible/inventory/nr7101.yml and
## carries no unit identifiers (AGENTS.md: MACs, serials and bench addresses are
## operator-private).
##
## Free vs paid: nothing here purchases or holds an activation code, and the
## paid download is not reachable from any target. `esim-gates` and
## `esim-cold-reset` cost nothing and are the two steps to run before spending
## one.

ESIM_PLAYBOOK := ansible/playbooks/nr7101-esim.yml
ESIM_INVENTORY := ansible/inventory/nr7101.yml
ESIM_RUN = ansible-playbook -i $(ESIM_INVENTORY) $(ESIM_PLAYBOOK) $(if $(HOST),-e ansible_host=$(HOST),) $(if $(LIMIT),--limit $(LIMIT),) $(ARGS)

esim-check: ## NR7101: prove the Ansible role is wired (syntax + inventory, no network)
	@ansible-playbook -i $(ESIM_INVENTORY) $(ESIM_PLAYBOOK) --syntax-check
	@echo "OK: playbook and role parse; nothing was contacted."
## Usage: make esim-check

esim-gates: ## NR7101: run every read gate on the unit (FREE — no card mutation, no code spent)
	@test -n "$(HOST)" || { echo "Usage: make esim-gates HOST=<unit-ip>"; echo "Refusing to guess a default: a default address is a default unit."; exit 1; }
	@echo "NOTE: installs the pinned bundle + gates script if absent (writes to the unit)."
	@echo "      For a pure dry run that writes nothing: make esim-gates-dry-run HOST=$(HOST)"
	@$(ESIM_RUN)
## Usage: make esim-gates HOST=192.0.2.10

esim-gates-dry-run: ## NR7101: read gates only, writes nothing (--check; needs the bundle already installed)
	@test -n "$(HOST)" || { echo "Usage: make esim-gates-dry-run HOST=<unit-ip>"; exit 1; }
	@echo "NOTE: --check writes nothing, so it cannot install the bundle. On a unit with"
	@echo "      nothing installed the play says so and stops — that is the correct answer."
	@$(ESIM_RUN) --check
## Usage: make esim-gates-dry-run HOST=192.0.2.10

esim-cold-reset: ## NR7101: gates INCLUDING the cold re-power (FREE — REQUIRED before any paid download)
	@test -n "$(HOST)" || { echo "Usage: make esim-cold-reset HOST=<unit-ip>"; exit 1; }
	@echo "NOTE: this re-powers the eUICC. It is a card-power event, not a profile"
	@echo "      operation — no activation code is involved — but do not remove the card."
	@$(ESIM_RUN) -e nr7101_esim_run_repower=true
## Usage: make esim-cold-reset HOST=192.0.2.10

esim-preflight: ## NR7101: the full download verdict (host-side, FREE; re-powers the card unless COLLECT_COLD_RESET=0)
	@test -n "$(HOST)" || { echo "Usage: make esim-preflight HOST=<unit-ip> [DP=rsp-3104.idemia.io] [COLLECT_COLD_RESET=0]"; exit 1; }
	@echo "NOTE: --collect-cold-reset re-powers the card. Pass COLLECT_COLD_RESET=0 to skip."
	@echo "      The verdict fails closed: BLOCKED means do not spend an activation code."
	@sh tools/nadanada/nr7101-esim-gates.sh preflight --host "$(HOST)" \
		$(if $(DP),--dp $(DP),) \
		--gates tools/nadanada/nr7101-esim-gates.sh \
		--relay-path "$$PWD/tools/nadanada/esim-http-relay/relay.py" \
		--evidence /tmp/g3-evidence.json \
		$(if $(filter 0,$(COLLECT_COLD_RESET)),,--collect-cold-reset)
## Usage: make esim-preflight HOST=192.0.2.10 DP=rsp-3104.idemia.io

esim-dp-reach: ## NR7101: prove the SM-DP+ answers from THIS host (FREE — any HTTP status passes)
	@test -n "$(DP)" || { echo "Usage: make esim-dp-reach DP=rsp-3104.idemia.io [CA=tools/nadanada/gsma-ci-bundle.pem]"; exit 1; }
	@printf 'DP %s -> HTTP ' "$(DP)"; \
	code=$$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 \
		--cacert "$(or $(CA),tools/nadanada/gsma-ci-bundle.pem)" "https://$(DP)/" 2>/dev/null); \
	echo "$$code"; \
	if [ "$$code" = "000" ]; then \
		echo "FAIL: no HTTP status. TLS, CA chain or routing is wrong — a code would be wasted."; exit 1; \
	fi; \
	echo "PASS: any HTTP status proves TLS + routing. 403/405 from a production DP is normal."
## Usage: make esim-dp-reach DP=rsp-3104.idemia.io

esim-relay: ## NR7101: run lpac on the unit THROUGH the host-side relay (ARGS='chip info')
	@test -n "$(HOST)" || { echo "Usage: make esim-relay HOST=<unit-ip> ARGS='chip info'"; exit 1; }
	@echo "NOTE: the relay is HOST-side by design — a unit with no profile has no WAN,"
	@echo "      so the SM-DP+ request must come from a machine that has one."
	@NADANADA_ROUTER=root@$(HOST) \
		NADANADA_CA_BUNDLE=tools/nadanada/gsma-ci-bundle.pem \
		python3 tools/nadanada/esim-http-relay/relay.py -- $(ARGS)
## Usage: make esim-relay HOST=192.0.2.10 ARGS='profile list'

esim-bogus-proof: ## NR7101: prove the pre-BPP protocol end-to-end with a BOGUS id (FREE, expected to be Refused)
	@test -n "$(HOST)" || { echo "Usage: make esim-bogus-proof HOST=<unit-ip>"; exit 1; }
	@echo "This spends NOTHING: the matching ID is fabricated, so the DP refuses it."
	@echo "Success is 'Refused' at the end. 'HTTP transport failed' means STOP."
	@NADANADA_ROUTER=root@$(HOST) \
		NADANADA_CA_BUNDLE=tools/nadanada/gsma-ci-bundle.pem \
		python3 tools/nadanada/esim-http-relay/relay.py -- \
		profile download -a 'LPA:1$$rsp-3104.idemia.io$$BOGUS-BOGUS-BOGUS-BOGUS' || true
## Usage: make esim-bogus-proof HOST=192.0.2.10
## SM-DP+ refusal causes lpac (and relay.py) to exit non-zero on the expected
## "Refused" outcome; `|| true` keeps make from failing on that expected refusal
## while the operator reads the transcript.
## The matching ID must stay bogus: the DP address is fixed and not a knob, so
## this target cannot be pointed at a real code by accident. A real code passed
## here would be consumed at the load stage.
## Quoting is load-bearing: `$$` becomes a literal `$` for make, and the shell
## single quotes stop it expanding that away to nothing. With double quotes the
## activation code silently loses its `$` separators and lpac reports
## activation_code "invalid" — a green-looking run that proved nothing.

esim-tests: ## NR7101: the hardware-free test suites for the gates and the role
	@python3 -m pytest tests/test_nr7101_esim_gates.py tests/test_esim_gates_preflight.py tests/test_esim_collect_reset.py tests/test_esim_preflight_fail_closed.py tests/test_esim_qmi_owners.py tests/test_download_gate.py tests/test_reset_evidence.py tests/test_nr7101_ansible_role.py -q

ipk: ## Build conwrt ipk for OpenWrt
	@$(SCRIPTS_DIR)/build_ipk.sh --output dist $(ARGS)

clean: ## Remove .tmp files from runs/
	@echo "Cleaning .tmp directories..."
	@find runs/ -type d -name '.tmp' -exec rm -rf {} + 2>/dev/null || true
	@echo "Done."

## ---------------------------------------------------------------------------
## Cellular WAN (ECM) on the NR7101
##
## These targets configure the data path that actually carries traffic on this
## hardware. They are separate from the eSIM targets above: those provision a
## profile onto the card, these turn a provisioned card into a working WAN.
##
## Order: esim-* first (the profile), then ecm-* (the data path).
##
## `ecm-wan` re-enumerates the modem's USB interface, which drops the WAN link
## for a few seconds. It does not touch the eSIM card and cannot spend a code.
## ---------------------------------------------------------------------------

ECM_PLAYBOOK := ansible/playbooks/nr7101-ecm.yml
ECM_RUN = ansible-playbook -i $(ESIM_INVENTORY) $(ECM_PLAYBOOK) $(if $(HOST),-e ansible_host=$(HOST),) $(if $(LIMIT),--limit $(LIMIT),) $(ARGS)
ECM_REQUIRE_HOST = test -n "$(HOST)" || { echo "Usage: make $(1) HOST=<unit-ip>"; echo "Refusing to guess a default: a default address is a default unit."; exit 1; }

ecm-check: ## NR7101: prove the ECM playbook parses (no network, contacts nothing)
	@ansible-playbook -i $(ESIM_INVENTORY) $(ECM_PLAYBOOK) --syntax-check
	@echo "OK: ECM playbook and role parse; nothing was contacted."
## Usage: make ecm-check

ecm-wan: ## NR7101: configure the ECM cellular WAN and ASSERT it carries traffic
	@$(call ECM_REQUIRE_HOST,ecm-wan)
	@echo "NOTE: this switches the modem's USB composition to ECM and re-enumerates it."
	@echo "      The WAN link drops for a few seconds. No card operation, no code spent."
	@echo "      It asserts on the node that an address, a default route and real"
	@echo "      traffic exist — the play's own report is not the evidence."
	@$(ECM_RUN)
## Usage: make ecm-wan HOST=192.0.2.10

ecm-status: ## NR7101: read the cellular WAN state from the node (read-only)
	@$(call ECM_REQUIRE_HOST,ecm-status)
	@ssh -o BatchMode=yes -o ConnectTimeout=10 root@$(HOST) '\
		echo "== netdev"; ip -4 addr show usb0 2>/dev/null | grep "inet " || echo "  no address"; \
		echo "== route"; ip route | grep "^default" || echo "  no default route"; \
		echo "== zone"; uci show firewall | grep -i "network" | grep -c cellular || echo "  not in a zone"; \
		echo "== probe"; ping -c 2 -W 3 -I usb0 1.1.1.1 2>&1 | tail -2'
## Usage: make ecm-status HOST=192.0.2.10

nr7101-storage-report: ## NR7101: read the real flash/UBI budget from the node (read-only)
	@test -n "$(HOST)" || { echo "Usage: make nr7101-storage-report HOST=<unit-ip>"; echo "Refusing to default: a default address is a default unit."; exit 1; }
	@ssh -o BatchMode=yes -o ConnectTimeout=10 root@$(HOST) '\
		echo "== mtd layout"; cat /proc/mtd; \
		echo "== ubi volumes"; for v in /sys/class/ubi/ubi0_*; do \
			printf "  %-14s data_bytes=%s reserved_ebs=%s\n" "$$(cat $$v/name)" "$$(cat $$v/data_bytes)" "$$(cat $$v/reserved_ebs)"; done; \
		echo "== eraseblock"; cat /sys/class/ubi/ubi0/eraseblock_size; \
		echo "== squashfs (/rom)"; df -h /rom | tail -1; \
		echo "== overlay"; df -h /overlay | tail -1; \
		echo "== rootfs_data cap (empty = auto-fill)"; fw_printenv -n rootfs_data_max 2>&1 | tail -1'
## Usage: make nr7101-storage-report HOST=192.0.2.10

nr7101-image-size-check: ## NR7101: gate image(s) on the UBI fit + overlay invariants
	@test -n "$(IMAGE)" || { echo "Usage: make nr7101-image-size-check IMAGE=<path.bin>"; echo "Budget: make nr7101-image-size-check IMAGE="; exit 1; }
	@python3 scripts/nr7101_image_size_check.py $(IMAGE)
## Usage: make nr7101-image-size-check IMAGE=out/...squashfs-sysupgrade.bin

nr7101-image-budget: ## NR7101: print the storage budget ceiling (no network)
	@python3 scripts/nr7101_image_size_check.py --print-budget
## Usage: make nr7101-image-budget

nr7101-image-tests: ## NR7101: the storage-gate test suite (hardware-free)
	@python3 -m pytest tests/test_nr7101_image_size_gate.py -q

ecm-rollback: ## NR7101: restore the modem's previous USB composition and remove the WAN config
	@$(call ECM_REQUIRE_HOST,ecm-rollback)
	@echo "NOTE: restores the composition recorded by the role and deletes the WAN"
	@echo "      interface. Does not touch the eSIM profile."
	@$(ECM_RUN) -e nr7101_ecm_rollback=true
## Usage: make ecm-rollback HOST=192.0.2.10

## ---------------------------------------------------------------------------
## NR7101 uplink failover (pbr + health-checking selector)
##
## `failover-converge` installs pbr and the failover daemon and asserts on the
## node that the running ruleset and the daemon exist. `failover-verify` is the
## both-directions fault-injection gate: it runs on a bench with one healthy leg
## and prints the mode it proved (`mode=full` when internet moved both ways,
## `mode=degraded` when only selection, policy and the fallback counter moved),
## so a one-leg run is evidence with a stated limit, never a silent skip.
## ---------------------------------------------------------------------------

FAILOVER_PLAYBOOK := ansible/playbooks/nr7101-failover.yml
FAILOVER_RUN = ansible-playbook -i $(ESIM_INVENTORY) $(FAILOVER_PLAYBOOK) $(if $(HOST),-e ansible_host=$(HOST),) $(if $(LIMIT),--limit $(LIMIT),) $(if $(ALIAS),-e nr7101_failover_hostkey_alias=$(ALIAS),) $(ARGS)
FAILOVER_REQUIRE_HOST = test -n "$(HOST)" || { echo "Usage: make $(1) HOST=<unit-ip>"; echo "Refusing to guess a default: a default address is a default unit."; exit 1; }
## The seat the host-key pin is keyed on (conwrt#1466). Every ssh/scp to the
## unit passes it as -o HostKeyAlias, so a different device at the same address
## can neither satisfy nor invalidate the pin. A SEAT name — never a serial, a
## MAC or an address. Override with ALIAS=<seat> when a host serves two units.
FAILOVER_HOSTKEY_ALIAS ?= nr7101-bench
FAILOVER_KNOWN_HOSTS ?= $$HOME/.ssh/known_hosts_nr7101
FAILOVER_SSH_OPTS = -o BatchMode=yes -o StrictHostKeyChecking=yes \
	-o UserKnownHostsFile=$(FAILOVER_KNOWN_HOSTS) \
	-o HostKeyAlias=$(FAILOVER_HOSTKEY_ALIAS) -o ConnectTimeout=10

failover-check: ## NR7101: prove the failover playbook parses (no network, contacts nothing)
	@ansible-playbook -i $(ESIM_INVENTORY) $(FAILOVER_PLAYBOOK) --syntax-check
	@echo "OK: failover playbook and role parse; nothing was contacted."
## Usage: make failover-check

failover-hostkey: ## NR7101: is the device at HOST the one pinned for ALIAS? (read-only; prints both fingerprints)
	@$(call FAILOVER_REQUIRE_HOST,failover-hostkey)
	@sh tools/nr7101/hostkey-probe.sh $(HOST) \
	  --alias $(FAILOVER_HOSTKEY_ALIAS) \
	  --known-hosts $(FAILOVER_KNOWN_HOSTS) $(HOSTKEY_PROBE_ARGS)
## Usage: make failover-hostkey HOST=192.0.2.10 [ALIAS=nr7101-bench]

failover-adopt: ## NR7101: pin an UNPINNED seat — after the box proves its board (writes the pin)
	@$(call FAILOVER_REQUIRE_HOST,failover-adopt)
	@sh tools/nr7101/seat-adopt.sh $(HOST) \
	  --alias $(FAILOVER_HOSTKEY_ALIAS) \
	  --known-hosts $(FAILOVER_KNOWN_HOSTS)
## Usage: make failover-adopt HOST=192.0.2.10 [ALIAS=nr7101-bench]

failover-converge: ## NR7101: install pbr + the failover daemon and verify on the node
	@$(call FAILOVER_REQUIRE_HOST,failover-converge)
	@$(FAILOVER_RUN)
## Usage: make failover-converge HOST=192.0.2.10

failover-status: ## NR7101: read leg health and the selected uplink (read-only)
	@$(call FAILOVER_REQUIRE_HOST,failover-status)
	@ssh $(FAILOVER_SSH_OPTS) root@$(HOST) '/usr/bin/nr7101-failover --status'
## Usage: make failover-status HOST=192.0.2.10

failover-verify: ## NR7101: both-directions fault-injection gate (runs on one healthy leg; prints mode=full|degraded)
	@$(call FAILOVER_REQUIRE_HOST,failover-verify)
	@$(FAILOVER_RUN) -e nr7101_failover_verify=true
## Usage: make failover-verify HOST=192.0.2.10

failover-tests: ## NR7101: hardware-free tests for the failover role
	@python3 -m pytest tests/test_nr7101_failover_role.py tests/test_nr7101_failover_hostkey.py tests/test_nr7101_netns_gate_harness.py -q
## Usage: make failover-tests

failover-dataplane: ## NR7101: execute the leg counter + mark policy on a real kernel (netns, needs sudo -n)
	@python3 -m pytest tests/test_nr7101_failover_dataplane.py -v
## Usage: make failover-dataplane

failover-netns-e2e: ## NR7101: decision -> kernel -> client receipt, both directions (netns, needs sudo -n)
	@python3 -m pytest tests/test_nr7101_failover_netns_e2e.py -v
## Usage: make failover-netns-e2e

phone-uplink-tests: ## NR7101: hardware-free tests for the phone-hotspot uplink role
	@python3 -m pytest tests/test_nr7101_phone_uplink_role.py -q
## Usage: make phone-uplink-tests

phone-uplink-check: ## NR7101: syntax-check the phone-uplink playbook (no unit touched)
	@ansible-playbook -i 'localhost,' ansible/playbooks/nr7101-phone-uplink.yml --syntax-check
## Usage: make phone-uplink-check

phone-uplink-status: ## NR7101: read the phone-uplink state (read-only)
	@test -n "$(HOST)" || { echo "Usage: make phone-uplink-status HOST=<unit-ip>"; echo "Refusing to default: a default address is a default unit."; exit 1; }
	@ssh -o StrictHostKeyChecking=yes -o ConnectTimeout=10 root@$(HOST) '\
	  echo "link:"; iw dev phy0-sta0 link 2>/dev/null | sed -n "s/.*SSID: /  ssid: /p;s/.*signal: /  signal: /p"; \
	  echo "address:"; ip -4 addr show dev phy0-sta0 2>/dev/null | sed -n "s/.*inet \([0-9.]*\).*/  \1/p"; \
	  echo "route:"; ip route show default | sed "s/^/  /"; \
	  echo "aps_on_radio0:"; for s in $$(uci show wireless | sed -n "s/^wireless\.\([a-z0-9_]*\)=wifi-iface/\1/p"); do \
	    [ "$$(uci -q get wireless.$$s.mode)" = "ap" ] && [ "$$(uci -q get wireless.$$s.disabled)" != "1" ] && echo "  $$s"; done; true'
## Usage: make phone-uplink-status HOST=192.0.2.10

phone-uplink-probe: ## NR7101: bounded end-to-end traffic proof through the phone leg (2 packets)
	@test -n "$(HOST)" || { echo "Usage: make phone-uplink-probe HOST=<unit-ip>"; echo "Refusing to default: a default address is a default unit."; exit 1; }
	@ssh -o StrictHostKeyChecking=yes -o ConnectTimeout=10 root@$(HOST) '\
	  ping -I phy0-sta0 -c 2 -W 3 1.1.1.1 2>&1 | tail -2; \
	  echo "--- dns ---"; nslookup openwrt.org 2>/dev/null | tail -2'
## Usage: make phone-uplink-probe HOST=192.0.2.10

rsim-status: ## NR7101: read the remote-SIM state (read-only; never toggles UIM Remote)
	@test -n "$(HOST)" || { echo "Usage: make rsim-status HOST=<unit-ip>"; echo "Refusing to default: a default address is a default unit."; exit 1; }
	@ssh -o StrictHostKeyChecking=yes -o ConnectTimeout=10 root@$(HOST) '\
	  echo "switch:"; wwandctl rsim $(MODEM) switch 2>&1 | head -3; \
	  echo "status:"; wwandctl rsim $(MODEM) 2>&1 | head -4; \
	  echo "sims:"; wwandctl sims 2>&1 | head -4'
## Usage: make rsim-status HOST=192.0.2.10 [MODEM=wwmodem_auto]

rsim-key: ## NR7101: print the restricted authorized_keys line for the SIM host
	@test -n "$(SIMHOST)" || { echo "Usage: make rsim-key HOST=<unit-ip> SIMHOST=<user>@<laptop>"; exit 1; }
	@ssh -o StrictHostKeyChecking=yes -o ConnectTimeout=10 root@$(HOST) \
	  'wwandctl rsim ssh-key $(SIMHOST) 2>&1 | head -14'
## Usage: make rsim-key HOST=192.0.2.10 SIMHOST=user@laptop

rsim-check: ## NR7101: syntax-check the SIM-lending playbook (no unit touched)
	@ansible-playbook -i 'localhost,' ansible/playbooks/nr7101-rsim-phone.yml --syntax-check
## Usage: make rsim-check

nr7101-hw-tests: ## NR7101: physical tests against a real unit (read-only; needs HOST)
	@test -n "$(HOST)" || { echo "Usage: make nr7101-hw-tests HOST=<unit-ip> [SSID=<expected ssid>]"; echo "Refusing to default: a default address is a default unit."; exit 1; }
	@CONWRT_REAL_NETWORK=1 NR7101_HOST=$(HOST) NR7101_EXPECT_SSID="$(SSID)" \
	  python3 -m pytest tests/live/test_nr7101_hw.py -m hardware -v
## Usage: make nr7101-hw-tests HOST=192.0.2.10 SSID=my-hotspot

phone-uplink-world: ## NR7101: report unsatisfiable apk world entries (read-only)
	@test -n "$(HOST)" || { echo "Usage: make phone-uplink-world HOST=<unit-ip>"; exit 1; }
	@ssh -o StrictHostKeyChecking=yes -o ConnectTimeout=10 root@$(HOST) '\
	  missing=""; for n in $$(sed -n "s/^\([^<>~= ][^<>~= ]*\).*/\1/p" /etc/apk/world | sort -u); do \
	    apk search --quiet --exact "$$n" 2>/dev/null | grep -qx "$$n" || missing="$$missing $$n"; done; \
	  echo "unsatisfiable:$${missing:- none}"; apk list --installed >/dev/null 2>&1 && echo "apk:ok" || echo "apk:BROKEN"'
## Usage: make phone-uplink-world HOST=192.0.2.10
sta-diagnose: ## NR7101: WHY a Wi-Fi STA leg will not associate (read-only, no unit writes)
## Usage: make sta-diagnose HOST=192.168.1.1 SSID=MyHotspot
## Gathers the scan and the association log from the unit, then classifies the
## failure. The distinction it makes is the one that costs hours: an AP on the
## wrong band, or too saturated to answer, looks EXACTLY like a wrong password
## in logread — and retyping the PSK is a guaranteed no-op for both.
## Read-only by construction: no uci write, no reload, no service action.
## Exits non-zero when the leg is BLOCKED, so it can gate other work.
	@test -n "$(HOST)" || { echo "refusing: pass HOST=<unit ip>"; exit 2; }
	@test -n "$(SSID)" || { echo "refusing: pass SSID=<wifi network name>"; exit 2; }
	@ansible-playbook -i 'localhost,' ansible/playbooks/nr7101-sta-diagnose.yml \
	  -e nr7101_sta_diagnose_host='$(HOST)' \
	  -e nr7101_sta_diagnose_ssid='$(SSID)'

sta-diagnose-check: ## NR7101: syntax-check the STA-diagnose playbook (touches nothing)
	@ansible-playbook -i 'localhost,' ansible/playbooks/nr7101-sta-diagnose.yml --syntax-check

sta-tests: ## NR7101: hardware-free tests for the STA failure classifier
	@python3 -m pytest tests/test_plan_nr7101_sta.py -q
## Usage: make sta-tests

# ---- NR7101 bootstrap (from scratch, one command) -------------------------
#
# Two targets by design: the read-only one is the DEFAULT, because a
# from-scratch command that mutates a unit the first time you run it is a
# command you cannot safely try. `bootstrap` proves the toolchain and the unit;
# `bootstrap-apply` then does the bring-up it just proved is possible.

bootstrap: ## NR7101: from scratch, ONE command — prove toolchain + unit (read-only; then says what to run)
	@test -n "$(HOST)" || { echo "Usage: make bootstrap HOST=<unit-ip>"; echo "Refusing to guess a default: a default address is a default unit."; exit 1; }
	@echo "== 1/6 toolchain"
	@command -v python3 >/dev/null || { echo "FAIL: python3 missing"; exit 1; }
	@command -v ansible-playbook >/dev/null || { echo "FAIL: ansible-playbook missing (pip install -e '.[dev,ansible]' inside the checkout)"; exit 1; }
	@command -v ssh >/dev/null || { echo "FAIL: ssh missing"; exit 1; }
	@command -v curl >/dev/null || { echo "OK: python3, ansible-playbook, ssh, curl"; }
	@echo "== 2/6 playbooks parse"
	@ansible-playbook -i $(ESIM_INVENTORY) $(ECM_PLAYBOOK) --syntax-check >/dev/null && echo "OK: ECM playbook"
	@ansible-playbook -i $(ESIM_INVENTORY) $(ESIM_PLAYBOOK) --syntax-check >/dev/null && echo "OK: eSIM playbook"
	@echo "== 3/6 unit reachable + identified"
	@ssh -o BatchMode=yes -o ConnectTimeout=10 root@$(HOST) 'echo "OK: ssh answered"' || { echo "FAIL: cannot ssh to $(HOST)"; echo "     keys must work (BatchMode); see docs/nr7101/ONBOARDING-FROM-SCRATCH.md"; exit 1; }
	@ssh -o BatchMode=yes -o ConnectTimeout=10 root@$(HOST) 'b=$$(cat /tmp/sysinfo/board_name); [ "$$b" = "zyxel,nr7101" ] && echo "OK: board $$b" || { echo "FAIL: board is $$b, expected zyxel,nr7101 — STOP, wrong unit"; exit 1; }'
	@echo "== 4/6 flash headroom"
	@ssh -o BatchMode=yes root@$(HOST) 'df -k /overlay | tail -1 | awk "{printf \"     overlay: %s MB free (%s used)\\n\", int(\$$4/1024), \$$5}"'
	@echo "== 5/6 modem + SIM"
	@$(MAKE) --no-print-directory _bootstrap_sim HOST=$(HOST)
	@echo "== 6/6 hardware-free test suites"
	@$(MAKE) --no-print-directory esim-tests
## Usage: make bootstrap HOST=192.0.2.10

# Helper: stream tools/nadanada/nr7101-bootstrap-sim.sh to the unit over ssh.
# The script lives in a file because the nested quoting of AT+QCFG="usbnet"
# inside a make recipe printed the command echo instead of the reply and
# looked like success.
_bootstrap_sim:
	@test -n "$(HOST)" || { echo "Usage: make _bootstrap_sim HOST=<unit-ip>"; exit 1; }
	@ssh -o BatchMode=yes -o ConnectTimeout=10 root@$(HOST) 'sh -s' < tools/nadanada/nr7101-bootstrap-sim.sh
	@echo ""
	@echo "PROVEN. Nothing was changed on the unit."
	@echo "Next, one command to bring it up:"
	@echo "    make bootstrap-apply HOST=$(HOST)"
## Usage: make bootstrap HOST=192.0.2.10

bootstrap-apply: ## NR7101: from scratch, ONE command — bring up the ECM cellular WAN and assert traffic
	@test -n "$(HOST)" || { echo "Usage: make bootstrap-apply HOST=<unit-ip>"; exit 1; }
	@$(MAKE) --no-print-directory bootstrap HOST=$(HOST)
	@echo ""
	@echo "== configuring the ECM cellular WAN (re-enumerates the modem; WAN drops a few seconds)"
	@$(ECM_RUN)
	@echo ""
	@echo "== independent read-back from the node (not the play's own report)"
	@$(MAKE) --no-print-directory ecm-status HOST=$(HOST)
	@echo ""
	@echo "If an address, a default route and 0% loss are above, the unit is a gateway."
	@echo "Next: a paid eSIM profile, if the SIM is empty — docs/nr7101/ONBOARDING-FROM-SCRATCH.md"
## Usage: make bootstrap-apply HOST=192.0.2.10

