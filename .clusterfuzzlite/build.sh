#!/bin/bash -eu
cd "$SRC/tauhaulity/rust_silicon_shield"
cargo fuzz build -O
FUZZ_TARGET_OUTPUT_DIR="fuzz/target/x86_64-unknown-linux-gnu/release"
for target in fuzz/fuzz_targets/*.rs; do
  name="$(basename "${target%.*}")"
  cp "${FUZZ_TARGET_OUTPUT_DIR}/${name}" "${OUT}/${name}"
done
