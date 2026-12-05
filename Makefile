.DEFAULT_GOAL := help
.PHONY: help preview demo-tui demo-rust-tui engine build test test-tui

RUST_TUI = rust/target/release/chain
RUST_CARGO = cargo +1.89.0
preview demo-rust-tui test-tui: export OPENTUI_LIB_DIR = $(shell sh scripts/opentui-native.sh)

help:
	@echo "Targets: preview, build, engine, test, test-tui"

preview:
	$(RUST_CARGO) build --locked --release --manifest-path rust/Cargo.toml -p chain-terminal
	$(RUST_TUI) --demo

demo-rust-tui:
	$(RUST_CARGO) run --locked --release --manifest-path rust/Cargo.toml -p chain-terminal -- --demo

engine:
	@python3 scripts/build-rust-engine.py --apple --if-stale

build:
	node scripts/build-native.mjs

test: engine
	swift test --force-resolved-versions
test-tui:
	$(RUST_CARGO) build --release --locked --manifest-path rust/Cargo.toml -p chain-terminal
	python3 -m venv .build/tui-venv
	.build/tui-venv/bin/pip install -r Tests/requirements-tui.txt
	.build/tui-venv/bin/python Tests/rust-tui.test.py
ifeq ($(shell uname -s),Darwin)
	python3 scripts/build-rust-engine.py --if-stale
	swift build --force-resolved-versions --product ChainOwnerFixture
endif
	.build/tui-venv/bin/python Tests/workspace.test.py

demo-tui: preview
