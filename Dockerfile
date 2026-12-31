FROM rust:1-slim-bookworm AS builder
WORKDIR /app
# Dependency layer: dummy main so Cargo.toml/Cargo.lock changes are the only cache buster
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
 && cargo build --release --locked \
 && rm -rf src
COPY src ./src
# build.rs generates the embedded skill pack into OUT_DIR; without it (or without
# agent-skills/) the crate fails to compile: env!("OUT_DIR") is undefined.
COPY build.rs ./
COPY agent-skills ./agent-skills
# Same failure mode for the payload pack: build.rs embeds attack-data/*.tsv, and a
# missing directory does not even fail the build (embed_attack_data tolerates the
# absent read_dir), so an image built without it silently ships an EMPTY payload
# pack -- worse than the OUT_DIR break, because nothing errors.
COPY attack-data ./attack-data
COPY templates ./templates
COPY tools.lock.toml ./
COPY policies ./policies
COPY data ./data
COPY probe ./probe
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git openssh-client curl jq \
 && rm -rf /var/lib/apt/lists/*
COPY --from=docker:29-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=builder /app/target/release/readyhai /usr/local/bin/readyhai
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin readyhai \
 && mkdir /data && chown readyhai:readyhai /data
ENV READYHAI_DATA=/data
ENV READYHAI_IN_CONTAINER=1
VOLUME /data
# CWD must be writable by uid 10001: `readyhai scan` writes readyhai-report/ into the current
# directory, and the image's default CWD (/) is root-owned read-only. /data is the volume the
# container already owns.
WORKDIR /data
USER 10001:10001
EXPOSE 8080
# SIGTERM (docker stop) drains for 8 s, removes the running scan's containers, then exits; give the
# container at least 15 s (`docker stop -t 20`; compose sets stop_grace_period: 20s) and run it with `--init`.
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD ["readyhai", "ping"]
ENTRYPOINT ["readyhai"]
CMD ["serve", "--bind", "0.0.0.0:8080"]
