# Standard POSIX build/install wrapper for TAUHAULITY.
# Honors standard environment variables: PYTHON, CARGO, PREFIX, DESTDIR, RUSTFLAGS.

PYTHON ?= python3
CARGO ?= cargo
PREFIX ?= /usr/local
DESTDIR ?=

.PHONY: all build wheel rust test check install uninstall clean

all: build

build: wheel

wheel:
	$(PYTHON) scripts/build_release.py

rust:
	cd rust_silicon_shield && $(CARGO) build --release

test:
	$(PYTHON) -m pytest

check:
	$(PYTHON) -S -c "import tauhaulity, tauhaulity.self_guard, tauhaulity.circuit, tauhaulity.bridge, tauhaulity.defense, tauhaulity.mcp"
	$(PYTHON) -m pytest
	cd rust_silicon_shield && $(CARGO) fmt --all -- --check && $(CARGO) clippy --all-targets -- -D warnings && $(CARGO) test

install: wheel
	@WHEEL=$$(ls dist/tauhaulity-*.whl | head -n 1); \
	if [ -n "$(DESTDIR)" ]; then \
		$(PYTHON) -m pip install --no-deps --no-build-isolation --force-reinstall --root="$(DESTDIR)" --prefix="$(PREFIX)" "$$WHEEL"; \
	else \
		$(PYTHON) -m pip install --no-deps --no-build-isolation --force-reinstall --prefix="$(PREFIX)" "$$WHEEL"; \
	fi

uninstall:
	$(PYTHON) -m pip uninstall -y tauhaulity

clean:
	rm -rf build .pytest_cache .coverage
