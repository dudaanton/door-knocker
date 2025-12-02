#!/bin/sh

docker run --rm -v $(pwd):/app -w /app messense/rust-musl-cross:x86_64-musl \
    cargo build --release --target x86_64-unknown-linux-musl
