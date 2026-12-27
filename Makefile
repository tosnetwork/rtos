# Config vars
clippy                     = rtos_block rtos_block_json emulator rtos_api
network_and_tools          = adnl lockfree pq_consensus pq_crypto raptorq rtosctl secrets-vault tl
vm_and_blocks              = assembler block block_json emulator
ci_run                     = block executor vm
perf_cmd                   = "record -F 997 --call-graph dwarf,16384 -g -o ./target/perf.data"
check                      =
config                     = --release
bm_cells                   = 1000000

#### Core

.SECONDEXPANSION:
.SUFFIXES:

build:
	@cargo build $(config)

check:
	@cargo check --all --tests --release
	@cargo check --all --tests --release --features "xp25"

clippy:
	@cargo clippy --package rtos_block --release --no-deps
	@cargo clippy --package rtos_block_json --release --no-deps
#	@cargo clippy --package emulator --release --no-deps
	@cargo clippy --package rtos_api --release --no-deps
	@cargo clippy --package rtos_assembler --release --no-deps
	@cargo clippy --package lockfree --release --no-deps

docker-image:
	@docker build --force-rm --no-cache .

fmt:
	@cargo +nightly fmt $(check) --manifest-path ./adnl/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./adnl/raptorq/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./assembler/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./block/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./block-json/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./executor/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./emulator/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./lockfree/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtos/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtos/catchain/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtos/consensus-common/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtos/simplex/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtos/storage/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtos/tests/compat_test/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtos/validator-session/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtosctl/commands/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtosctl/common/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtosctl/contracts/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtosctl/control-client/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtosctl/rtosctl/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtosctl/service/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./rtosctl/rtos-http-api-client/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./tl/rtos_api/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./tl/rtos_tl_codegen/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./secrets-vault/Cargo.toml
	@cargo +nightly fmt $(check) --manifest-path ./vm/Cargo.toml
	@rustfmt +nightly $(check) --edition 2021 --config-path ./ ./common/src/config.rs
	@rustfmt +nightly $(check) --edition 2021 --config-path ./ ./common/src/info.rs
	@rustfmt +nightly $(check) --edition 2021 --config-path ./ ./common/src/log.rs
	@rustfmt +nightly $(check) --edition 2021 --config-path ./ ./common/src/test.rs
	@rustfmt +nightly $(check) --edition 2021 --config-path ./ ./common/build/build.rs

#### Tests

# CI runs each group on a machine of its own. A new package goes into one of them, `make test` is all of them.
# ci/test_test_groups.py compares the names with those in CI and finds a package that is in no group.
test_groups = node node-libraries network-and-tools vm-and-blocks

test: $(addprefix tests-, $(test_groups))
	@:

tests-node: test-rtos-node
	@:

tests-node-libraries: test-rtos-packages
	@:

tests-network-and-tools: $(addprefix test-, $(network_and_tools))
	@:

tests-vm-and-blocks: $(addprefix test-, $(vm_and_blocks)) $(addprefix test-ci_run-, $(ci_run))
	@:

test-ci_run-%:
	@cargo test $(what) $(config) --package rtos_$* --features "ci_run" -- --nocapture

test-%:
	@cargo test $(what) $(config) --package rtos_$* -- --nocapture

# Multi-command test targets are split into one target per command, so that
# `make -k test` still runs the later commands after an earlier one fails. The
# aggregate targets keep an empty recipe so the `test-%` pattern does not apply.
test-adnl: test-adnl-adnl test-adnl-overlay test-adnl-rldp test-adnl-quic test-adnl-others
	@:

test-adnl-adnl:
	@cargo test test_adnl_$(what) $(config) --package adnl --features "client,server,node,telemetry" -- --nocapture

test-adnl-overlay:
	@cargo test test_overlay_$(what) $(config) --package adnl --features "client,server,node" -- --nocapture

test-adnl-rldp:
	@cargo test test_rldp_$(what) $(config) --package adnl --features "client,server,node,debug" -- --nocapture

test-adnl-quic:
	@cargo test test_quic_$(what) $(config) --package adnl --features "client,server,node,telemetry" -- --nocapture

# The tests of the directory `tests` that the names above leave out. Those of the library run in the conformance job.
test-adnl-others:
	@cargo test $(what) $(config) --package adnl --test '*' --features "client,server,node,telemetry" -- --nocapture \
		--skip test_adnl_ --skip test_overlay_ --skip test_rldp_ --skip test_quic_

test-lockfree:
	@cargo test $(what) $(config) --package lockfree -- --nocapture

test-raptorq:
	@cargo test $(what) $(config) --package raptorq -- --nocapture

test-catchain:
	@cargo test $(what) $(config) --package catchain -- --nocapture

test-consensus-common:
	@cargo test $(what) $(config) --package consensus-common -- --nocapture

# The node binaries are a sibling prerequisite rather than this target's own
# recipe: under `make -k` a failed package must not skip them.
test-rtos: test-rtos-packages test-rtos-node
	@:

test-rtos-packages: test-storage test-catchain test-consensus-common test-simplex test-validator_session
	@:

test-rtos-node: test-rtos-bins test-rtos-lib test-rtos-process
	@:

test-rtos-bins:
	@cargo test $(what) $(config) --bins --features "ci_run" -- --nocapture

# The library has tests that the node binary does not have. Only these are run here, the others run with the binary.
test-rtos-lib:
	@bash ci/run_library_only_tests.sh "$(what)" $(config) --features "ci_run"

test-rtos-process:
	@cargo test $(what) $(config) --test exit_codes --test release_profile --features "ci_run" -- --nocapture

test-rtosctl:
	$(MAKE) -C rtosctl test what=$(what) config=$(config)

test-secrets-vault:
	@cargo test $(what) $(config) --package secrets-vault -- --nocapture

test-simplex:
	@cargo test $(what) $(config) --package simplex -- --nocapture

test-storage:
	@cargo test $(what) $(config) --package storage -- --nocapture

test-tl: test-tl-codegen test-tl-api
	@:

test-tl-codegen:
	@cargo test $(what) $(config) --package rtos_tl_codegen -- --nocapture

test-tl-api:
	@cargo test $(what) $(config) --package rtos_api -- --nocapture

test-emulator:
	@cargo test $(what) $(config) --package emulator -- --nocapture

test-validator_session:
	@cargo test $(what) $(config) --package validator_session -- --nocapture

xp25-test: xp25-test-adnl xp25-test-block xp25-test-rtos

xp25-test-adnl:
	@cargo test test_adnl $(config) --package adnl --features "client,server,node,telemetry,xp25" -- --nocapture
	@cargo test test_overlay $(config) --package adnl --features "client,server,node, xp25" -- --nocapture
	@cargo test test_rldp $(config) --package adnl --features "client,server,node, xp25" -- --nocapture

xp25-test-block:
	@cargo test $(what) $(config) --package rtos_block --features "ci_run,xp25" -- --nocapture

xp25-test-rtos:
	@cargo test $(what) $(config) --bins --features "ci_run,xp25" -- --nocapture

test-overlay:
	@cargo test --test test_overlay --release --package adnl --features "client,server,node" -- --test-threads=1 --nocapture

#### Tools

cells_benchmark:
	@cargo build --release --bin benchmark
	target/release/benchmark generate-boc target/boc1.boc $(bm_cells)
	target/release/benchmark generate-boc target/boc2.boc $(bm_cells)
	target/release/benchmark generate-boc target/boc3.boc $(bm_cells)
	target/release/benchmark apply-boc target/boc1.boc ./target/benchmark_db --cleanup
	target/release/benchmark apply-boc target/boc2.boc ./target/benchmark_db
	target/release/benchmark apply-boc target/boc3.boc ./target/benchmark_db
	rm -rf ./target/benchmark_db
	rm target/boc*.boc

console:
	@cargo run $(config) --bin console -- --config ./devnet/console.json

key:
	@cargo run $(config) --bin crypto -- gen key

keyid:
	@cargo run $(config) --bin crypto -- get adnl-id --secret-file $(what)

resolve:
	@cargo run $(config) --bin adnl_resolve $(what)

run:
	@PID=$$(ps ax | grep "rtos --configs" | grep -v grep | awk '{print $$1}'); \
	echo $$PID; \
	[ -n "$$PID" ] && kill $$PID 2>/dev/null || true; \
	while [ -n "$$PID" ] && kill -0 $$PID 2>/dev/null; do sleep 0.1; done
	@cargo run --bin rtos $(config) -- --configs ./target > ./target/log 2>&1 &

tag:
	$(eval TAG = $(if $(what),$(what),latest))
	@-git tag -d $(TAG)
	@-git push --delete origin $(TAG)
	@git tag $(TAG)
	@git push origin $(TAG)

bench:
	@cargo bench -p adnl --features debug

profile:
	bench=$$(ls -t ./target/release/deps/bench_rldp-* | head -n 1) && flamegraph -v -o ./target/rldp.svg -c $(perf_cmd) -- $$bench

bin:
	@cargo build --bin $(what) $(config) --features export_key

bins:
	@cargo build --bins $(config) --features export_key

check_features:
	@echo "default features"
	@cargo check
	@echo "no-default-features"
	@cargo check --no-default-features
	@echo "default features + xp25"
	@cargo check --features "xp25"

package:
	@cargo run $(config) --bin print -- --package $(what)

#### Supplementary

help:
	@echo "Core:"
	@echo "  build              - Build the project"
	@echo "  check              - Compilation check"
	@echo "  check_features     - Check with different feature sets"
	@echo "  clippy             - Run Clippy lints"
	@echo "  docker-image       - Build Docker image"
	@echo "  fmt                - Run cargo fmt"
	@echo "  run                - Run node locally"
	@echo "  test               - Run all tests"
	@echo ""
	@echo "Tools:"
	@echo "  bench              - Run ADNL benchmarks"
	@echo "  bin what=<name>    - Build specific binary"
	@echo "  bins               - Build all binaries"
	@echo "  cells_benchmark    - Run cells benchmark"
	@echo "  console            - Run console tool"
	@echo "  key                - Generate key"
	@echo "  keyid what=<secret>- Get ADNL ID from secret key"
	@echo "  package what=<..>  - Print package"
	@echo "  profile            - Run flamegraph profiling"
	@echo "  resolve what=<..>  - Resolve ADNL address"
	@echo "  tag what=<tag>     - Tag and push"
