.PHONY: verify test release bench-check

BIN := target/release/mini-mcpd

verify:
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo test --locked
	python3 -m json.tool server.json > /dev/null
	$(MAKE) bench-check

test:
	cargo test --locked

release:
	cargo build --release --locked
	./$(BIN) --version
	./$(BIN) --check

bench-check:
	python3 -m py_compile benchmarks/fixture_server.py benchmarks/run_mcp_bench.py tests/e2e_suite.py
	python3 benchmarks/run_mcp_bench.py --help > /dev/null
