FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:5c525c956402dbbef44910f1c8a48e44927ef949048fc03070bc8346e76e3e0c
COPY rust_silicon_shield "$SRC/tauhaulity/rust_silicon_shield"
COPY .clusterfuzzlite/build.sh "$SRC/"
WORKDIR "$SRC/tauhaulity/rust_silicon_shield/fuzz"
RUN chmod +x "$SRC/build.sh" && cargo fetch
WORKDIR "$SRC/tauhaulity"
