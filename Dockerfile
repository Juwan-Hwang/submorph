# submorph serve: the converter, subscription links and the web UI in one
# small image. Build: docker build -t submorph .
# Run:   docker run -d -p 127.0.0.1:8787:8787 -v submorph-data:/data \
#          -e SUBMORPH_TOKEN=change-me submorph
# See deploy/README.md.

# ---- 1. Rust: the server binary (static, musl) and the wasm engine ----
FROM rust:1-alpine AS rust
RUN apk add --no-cache gcc musl-dev binaryen
RUN rustup target add wasm32-unknown-unknown
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY crates crates
COPY web/scripts/build-wasm.sh web/scripts/build-wasm.sh
# wasm-bindgen-cli must match the wasm-bindgen version in Cargo.lock.
RUN v=$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/version = |"/, ""); print; exit}' Cargo.lock) \
 && cargo install wasm-bindgen-cli --version "$v" --locked
RUN cargo build --release --locked --features server \
 && sh web/scripts/build-wasm.sh

# ---- 2. Web UI ----
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
COPY --from=rust /src/web/src/wasm/pkg src/wasm/pkg
RUN npx vite build

# ---- 3. Runtime: just the binary and the static files ----
FROM scratch
COPY --from=rust /src/target/release/submorph /usr/local/bin/submorph
COPY --from=web /src/web/dist /usr/share/submorph/web
# TLS roots are built into the binary (webpki-roots); no CA bundle needed.
ENV SUBMORPH_LISTEN=0.0.0.0:8787 \
    SUBMORPH_WEB_ROOT=/usr/share/submorph/web
VOLUME /data
EXPOSE 8787
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/submorph", "serve"]
CMD ["--short-links", "/data/short-links.jsonl", "--trust-proxy"]
