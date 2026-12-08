SHELL := /bin/bash
SCRIPTS_DIR := scripts
SCHEMAS_DIR := schemas

.PHONY: help esim-check esim-install esim-repower lint typecheck validate-schemas validate-models check-pins gen-status init run-step redact validate commit-run test check-bats test-live smoke ci ipk clean integration bench e2e labgrid-check labgrid-test MODEL ?= RELEASE ?= detect flash flash-uboot source-image recovery sta rust-ci rust-test rust-nostd-parity openwrt-toolchain-check

# --- eSIM ---
# --- Ansible-driven eSIM workflows (NR7101) --------------------------------
#
# These wrap the playbooks in ansible/ so the eSIM work is reproducible from a
# clean checkout, on someone else's unit, without reading a chat log.
#
# Design rules, each because the alternative cost something real:
#
#  * HOST is explicit and has no default. The inventory ships a TEST-NET-1
#    placeholder (RFC 5737) that cannot reach anything, so an unset HOST fails
#    at connect instead of quietly touching the wrong box.
#  * `esim-check` is read-only (`--check`) and is the only target safe to run
#    unattended.
#  * NO target spends an activation code. The paid download stays manual on
#    purpose: a code is single-use, and a make target is too easy to re-run by
#    accident. See docs/nr7101/REPLICATOR-NOTES.md.
#
# Usage:
#   make esim-check   HOST=192.0.2.10
#   make esim-install HOST=192.0.2.10
#   make esim-repower HOST=192.0.2.10

ANSIBLE ?= ansible-playbook
ESIM_INV ?= ansible/inventory/nr7101.yml
ESIM_PLAY ?= ansible/playbooks/nr7101-esim.yml

# Fail loudly rather than guess a target. HOST has no default on purpose: the
# inventory placeholder is TEST-NET-1 and must never be treated as real.
ESIM_HOST_ARG = $(if $(HOST),-e ansible_host=$(HOST),$(error HOST is required, e.g. make esim-check HOST=192.0.2.10))

esim-check: ## eSIM read-only gates on the unit (HOST=). Writes nothing.
	@echo "== eSIM read-only gates against $(HOST) =="
	$(ANSIBLE) -i $(ESIM_INV) $(ESIM_PLAY) $(ESIM_HOST_ARG) --check

esim-install: ## Install the pinned lpac bundle + gates on the unit (HOST=). No card writes.
	@echo "== eSIM bundle install against $(HOST) =="
	$(ANSIBLE) -i $(ESIM_INV) $(ESIM_PLAY) $(ESIM_HOST_ARG)

esim-repower: ## Card cold re-power via QMI (HOST=). The documented cure for a stale card session.
	@echo "== eSIM cold re-power against $(HOST) =="
	$(ANSIBLE) -i $(ESIM_INV) $(ESIM_PLAY) $(ESIM_HOST_ARG) \
		-e nr7101_esim_run_repower=true

help: ## Show this help
	@echo "Usage: make [target] [ARGS='...']"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

lint: ## Run ruff, severity-gated shellcheck (when installed), and shell syntax checks
	@echo "Running ruff..."
	@ruff check scripts tests
	@echo "Running shellcheck (severity=error) over scripts/ + recipes/ + tests/smoke.sh + tools/nadanada/..."
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck --severity=error $(SCRIPTS_DIR)/*.sh $(SCRIPTS_DIR)/lib/*.sh $(SCRIPTS_DIR)/conwrt-lite/lib/*.sh recipes/*/*.sh recipes/*/*/*.sh tests/smoke.sh tools/nadanada/*.sh 2>/dev/null \
			|| { echo "FAIL: shellcheck findings at severity=error (see above)"; exit 1; }; \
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
		echo "Usage: make source-image MODEL=glinet-mt3000 [RELEASE=24.10.2]"; \
		exit 1; \
	fi
	@cargo run --quiet -p conwrt-cli -- source-image --model-id $(MODEL) $(if $(RELEASE),--release $(RELEASE),) $(ARGS)
## Usage: make source-image MODEL=glinet-mt3000 RELEASE=24.10.2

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
	@pytest tests -m "not integration and not bench and not live" --timeout=120 --timeout-method=signal
	@pytest tests/integration/test_use_cases_dry_run.py -q
	@$(MAKE) smoke
	@$(MAKE) check-bats

test-all: ## Everything `test` runs plus QEMU integration tests inline (KVM hosts only)
	@pytest tests
	@$(MAKE) smoke
	@$(MAKE) check-bats

check-bats: ## Bats shell checks — shared by `test` and `test-all` (skips gracefully without bats-core)
	@if command -v bats >/dev/null 2>&1; then \
		bats tests/*.bats; \
	else \
		echo "bats-core is not installed; skipping bats tests"; \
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
	cargo check -p conwrt-types -p conwrt-core -p conwrt-protocols -p conwrt-agent-proto -p conwrt-agent-io -p conwrt-executor -p conwrt-probe-core --no-default-features --target thumbv7em-none-eabihf
	cargo check -p conwrt-agent-io --no-default-features --features embassy-net --target thumbv7em-none-eabihf
	cargo check -p conwrt-executor --no-default-features --features embassy-net --target thumbv7em-none-eabihf

parity-check: ## #118: Python(jsonschema) and Rust(types) must agree on corpus + negatives
	@python3 -m pytest tests/test_model_schema_parity.py -q
	@cargo run --quiet -p conwrt-cli -- models --dir models >/dev/null
	@python3 scripts/parity_negative_check.py

rust-test: ## Run Rust workspace tests only
	cargo test --workspace

ipk: ## Build conwrt ipk for OpenWrt
	@$(SCRIPTS_DIR)/build_ipk.sh --output dist $(ARGS)

clean: ## Remove .tmp files from runs/
	@echo "Cleaning .tmp directories..."
	@find runs/ -type d -name '.tmp' -exec rm -rf {} + 2>/dev/null || true
	@echo "Done."
