FROM gcr.io/oss-fuzz-base/base-builder-rust
COPY . $SRC/tauhaulity
WORKDIR $SRC/tauhaulity
COPY .clusterfuzzlite/build.sh $SRC/
RUN chmod +x $SRC/build.sh && cd $SRC/tauhaulity/rust_silicon_shield/fuzz && cargo fetch
