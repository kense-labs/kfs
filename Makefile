K ?= /Volumes/GXF-Q-8T/kense/kcl/build/k
JAVA_BIN ?= /opt/homebrew/opt/openjdk/bin
TLA_SKILL ?= /Users/roylin/.gemini/config/plugins/dmoka-skills/skills/model-check-design

.PHONY: lock audit test build linux-c e2e orbstack-e2e orbstack-ga-e2e verify bench all clean

lock:
	$(K) lock

audit:
	$(K) audit

test:
	$(K) test --locked

build:
	@mkdir -p build
	$(K) build main.k -O2 -o build/kfs

linux-c:
	@mkdir -p build
	$(K) --standalone -o build/kfs_linux.c main.k

e2e: build
	bash tests/run_live_s3_e2e.sh

orbstack-e2e: linux-c
	bash tests/run_orbstack_vm_e2e.sh

orbstack-ga-e2e: linux-c
	bash tests/run_orbstack_ga_e2e.sh

verify:
	PATH="$(JAVA_BIN):$$PATH" DMOKA_TLA_SCRIPTS="$(TLA_SKILL)/scripts" bash tests/verify_tla.sh

bench: build
	python3 tests/bench_kfs.py

all: lock audit test build e2e verify

clean:
	rm -rf build kfs-data *.db *.db-wal *.db-shm
