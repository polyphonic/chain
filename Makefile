.DEFAULT_GOAL := help
.PHONY: help preview production run-rust engine build signed signed-dry-run test test-tui test-tui-performance test-owner test-mcp check demo demo-tui package rust-engine test-rust demo-rust-tui brand-install brand-build brand-check brand-serve brand-prepare-deploy
brand-install:
	npm ci --prefix packaging/brand/site
brand-build:
	npm run build --prefix packaging/brand/site
	python3 packaging/brand/scripts/package-kit.py
brand-check:
	python3 packaging/brand/scripts/check-kit.py
brand-serve:
	python3 -m http.server 8765 --bind 127.0.0.1 --directory packaging/brand
brand-prepare-deploy: brand-build brand-check
	python3 packaging/brand/scripts/prepare-vercel.py
# The two everyday commands (shown first by `make help`):
#   make preview                      Rust terminal app on synthetic data; no signing.
#   make production                   Local Polyphonic CLI and terminal.
RUST_TUI = target/release/chain-tui
# keepass needs Rust 1.89. The engine alone supports 1.81, or 1.88 with wire.
RUST_CARGO = cargo +1.89.0
preview demo-rust-tui test-rust test-tui test-tui-performance test-key-use: export OPENTUI_LIB_DIR = $(shell sh scripts/opentui-native.sh)
ifneq ($(filter production signed signed-dry-run run-rust,$(MAKECMDGOALS)),)
ifneq ($(strip $(SIGNING)),)
$(error Remove SIGNING; these targets use the Polyphonic configuration)
endif
endif
help:
	@echo "Everyday:"
	@echo "  make preview                     Rust terminal app on synthetic data (no signing)"
	@echo "  make linux                       Build the portable Linux CLI, TUI and MCP server"
	@echo "  make production                  signed Polyphonic CLI on your vault"
	@echo "Also: build, signed, signed-dry-run, demo, demo-tui, demo-rust-tui, rust-engine,"
	@echo "      test, test-rust, test-owner, test-key-use, test-mcp, test-tui, check, package, brand-*"
.PHONY: linux install-linux
linux:
	sh linux/build.sh "$(LINUX_TARGET)"

PREFIX ?= $(HOME)/.local
install-linux: linux
	install -d "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/share/doc/chain"
	install -m 755 dist/linux/chain "$(DESTDIR)$(PREFIX)/bin/chain"
	cp -R dist/linux/licenses "$(DESTDIR)$(PREFIX)/share/doc/chain/"

preview:
	$(RUST_CARGO) build --locked --release --manifest-path Cargo.toml -p chain-tui
	$(RUST_TUI) --demo
production:
	node scripts/build-native.mjs
	rm -rf dist/polyphonic/Chain.next.app
	python3 scripts/build-signed.py --output dist/polyphonic/Chain.next.app
	@dist/polyphonic/Chain.next.app/Contents/MacOS/chain engine self-test --require-rust >/dev/null 2>&1 || \
		{ echo "Rust engine self-test failed; the terminal app was not opened." >&2; exit 1; }
	rm -rf dist/polyphonic/Chain.app && mv dist/polyphonic/Chain.next.app dist/polyphonic/Chain.app
	dist/polyphonic/Chain.app/Contents/MacOS/chain tui
run-rust:
	@$(MAKE) --no-print-directory preview
demo-rust-tui:
	$(RUST_CARGO) run --locked --release --manifest-path Cargo.toml -p chain-tui -- --demo
# The Rust engine is built automatically when missing or stale; rust-engine forces a rebuild.
engine:
	@python3 scripts/build-rust-engine.py --apple --if-stale
rust-engine:
	python3 scripts/build-rust-engine.py --apple
test-rust:
	$(RUST_CARGO) test --locked --manifest-path Cargo.toml
	$(RUST_CARGO) clippy --locked --manifest-path Cargo.toml --all-targets -- -D warnings
ifneq ($(filter Darwin Linux,$(shell uname -s)),)
	python3 Tests/rust-audit-abi.test.py
endif
build:
	node scripts/build-native.mjs
# Sign dist/chain into dist/Chain.app with the Polyphonic profile.
signed:
	python3 scripts/build-signed.py $(SIGNED_ARGS)
signed-dry-run:
	python3 scripts/build-signed.py --dry-run $(SIGNED_ARGS)
test: engine
	swift test --force-resolved-versions
.PHONY: test-key-use
test-key-use: engine
	$(RUST_CARGO) build --locked --manifest-path Cargo.toml -p chain-tui
	swift build --force-resolved-versions --product chain
	python3 Tests/key-use.test.py
test-tui:
	$(RUST_CARGO) build --release --locked --manifest-path Cargo.toml -p chain-tui
	python3 -m venv .build/tui-venv
	.build/tui-venv/bin/pip install -r Tests/requirements-tui.txt
ifeq ($(shell uname -s),Darwin)
	python3 scripts/build-rust-engine.py --if-stale
	swift build --force-resolved-versions --product ChainOwnerFixture
endif
	.build/tui-venv/bin/python Tests/rust-tui.test.py
	.build/tui-venv/bin/python Tests/rust-vault-selection.test.py
	python3 Tests/kdbx-command.test.py
	python3 Tests/mcp-scoped-read.test.py --portable
	.build/tui-venv/bin/python Tests/workspace.test.py
test-tui-performance:
	$(RUST_CARGO) build --release --locked --manifest-path Cargo.toml -p chain-tui
	python3 -m venv .build/tui-venv
	.build/tui-venv/bin/pip install -r Tests/requirements-tui.txt
	.build/tui-venv/bin/python Tests/tui-performance.test.py
test-owner: engine
	swift build --force-resolved-versions --product ChainOwnerFixture
	CHAIN_OWNER_FIXTURE_BINARY="$(CURDIR)/.build/debug/ChainOwnerFixture" node --test Tests/owner-protocol.test.mjs
	python3 Tests/signing.test.py
test-mcp: engine
	swift build --force-resolved-versions --product chain
	swift build --force-resolved-versions --product ChainMCPFixture
	node --test Tests/mcp-transport.test.mjs Tests/mcp-git.test.mjs
	python3 Tests/mcp-scoped-read.test.py
	python3 Tests/chainpass.test.py
	npm ci --prefix Tests/host --ignore-scripts --no-audit --no-fund
	node Tests/host/memory-proof.mjs
check: test test-owner build
	swift run --force-resolved-versions --package-path Tests/Consumer ConsumerProof
	node --test Tests/protocol.test.mjs Tests/agent-setup.test.mjs
	$(MAKE) test-mcp
	python3 Tests/terminal.test.py
	$(MAKE) test-tui
	python3 Tests/asset-metadata.test.py
	node --test Tests/package.test.mjs
demo: engine
	swift run chain demo
demo-tui: preview
package:
	# Requires the separately prepared provisioned dist/Chain.app; see docs/releasing.md.
	npm pack --dry-run
