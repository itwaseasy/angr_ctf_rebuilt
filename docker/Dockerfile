# Build image: GNU toolchain (x86-64 + i386 via multilib), CMake, jinja2.
# No angr here — solving runs in a separate Python venv.
#
# Base pinned by digest so rebuilding this image yields the same toolchain (and so
# the same byte-for-byte binaries) regardless of when it is built. The tag is kept
# for readability; the digest is what actually selects the image. To intentionally
# move to a newer base: docker pull debian:trixie-slim, then update the sha256 below
# to `docker image inspect debian:trixie-slim --format '{{index .RepoDigests 0}}'`.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

RUN DEBIAN_FRONTEND=noninteractive \
    apt-get update && \
    apt-get install -y --no-install-recommends \
      gcc gcc-multilib cmake make python3 python3-jinja2 ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# docker run --rm -v "$PWD":/src angr-ctf-build [x64|x86 ...]
# seed override: add  -e ANGRCTF_SEED=alice
ENTRYPOINT ["/src/scripts/build.sh"]
