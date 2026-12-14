.PHONY: verify verify-win test test-ext test-hostile-dom release bench-check bench-transport portal-demo portal-smoke ext-zip release-assets release-macos cws-bundle reload-ext e2e-live

BIN := target/release/mini-mcpd

verify:
	bash scripts/check_guardrails.sh
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo test --locked
	python3 -m json.tool server.json > /dev/null
	python3 -m json.tool extension/manifest.json > /dev/null
	@if command -v node >/dev/null 2>&1; then for f in extension/*.js extension/lib/*.js src/admin_ui/*.js; do node --check "$$f" || exit 1; done; node tests/admin_portal.cjs; fi
	bash -n scripts/*.sh
	$(MAKE) bench-check

verify-win:
	cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets -- -D warnings

test:
	cargo test --locked

test-ext:
	node tests/ext_unit_tests.mjs

test-hostile-dom:
	node tests/hostile_dom_e2e.mjs

release:
	cargo build --release --locked
	./$(BIN) --version
	./$(BIN) --check

bench-check:
	python3 -m py_compile benchmarks/fixture_server.py benchmarks/run_mcp_bench.py benchmarks/bench_transport.py tests/e2e_suite.py tests/portal_smoke.py
	python3 benchmarks/run_mcp_bench.py --help > /dev/null
	python3 benchmarks/bench_transport.py --help > /dev/null

portal-demo:
	node scripts/portal_demo.cjs

portal-smoke:
	cargo build --locked
	python3 tests/portal_smoke.py target/debug/mini-mcpd$(if $(filter Windows_NT,$(OS)),.exe,)

bench-transport:
	python3 benchmarks/bench_transport.py --runs 5 --url http://127.0.0.1:8790 --fixture-url http://127.0.0.1:18925/signup

ext-zip:
	@mkdir -p dist
	@python3 -c 'import pathlib, zipfile; root = pathlib.Path("extension"); out = pathlib.Path("dist/computer-use-mini-chrome-extension.zip"); skip = {"__pycache__"}; zf = zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED); [zf.write(p, p.relative_to(root)) for p in sorted(root.rglob("*")) if p.is_file() and not any(part.startswith(".") or part in skip for part in p.relative_to(root).parts) and not p.name.endswith(("~", ".tmp", ".swp", ".bak"))]; zf.close(); print(f"Built {out} ({out.stat().st_size} bytes)")'

release-assets:
	bash scripts/package_release.sh --out-dir dist

release-macos:
	bash scripts/package_release.sh --macos

cws-bundle:
	bash scripts/prepare_cws_bundle.sh

reload-ext:
	@curl -fsS -X POST "http://127.0.0.1:$${MINI_MCP_PORT:-8790}/api/admin/reload-extension" -H "Origin: http://127.0.0.1:$${MINI_MCP_PORT:-8790}" && echo ""

e2e-live:
	python3 tests/e2e_suite.py --live-url http://127.0.0.1:8790
