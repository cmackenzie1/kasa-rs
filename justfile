default:
    @just --list

fmt:
    cargo fmt --all

build:
    cargo build --all-targets --all-features

lint:
    cargo clippy --all-targets --all-features -- -D warnings

test:
    cargo test --all-features
