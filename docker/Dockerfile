# Build image: GNU toolchain (x86-64 + i386 via multilib), CMake, jinja2.
# No angr here, solving runs in a separate Python venv.
#
# The base is pinned by digest, and apt is pinned to the snapshot that base was made
# from (below), so rebuilding this image gives the same toolchain, and so the same
# binaries byte for byte, no matter when you build it. The tag is kept for
# readability, the digest is what actually selects the image. To move to a newer
# base on purpose: docker pull debian:trixie-slim, then update the sha256 below to
# `docker image inspect debian:trixie-slim --format '{{index .RepoDigests 0}}'`.
# The apt snapshot follows it.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

# The digest alone doesn't pin what apt-get installs: it takes whatever the Debian
# archive has today (a later glibc update changed the static level 13). The base
# image's debian.sources lists the snapshot.debian.org URL it was made from in a
# comment next to each URIs line, so use those instead. The snapshot's Release
# files have expired, hence Check-Valid-Until=false (the signatures are still
# checked).
RUN sed -i -E -e '/^URIs: /d' -e 's|^# (http://snapshot\.debian\.org/.*)|URIs: \1|' \
      /etc/apt/sources.list.d/debian.sources \
 && DEBIAN_FRONTEND=noninteractive \
    apt-get -o Acquire::Check-Valid-Until=false update && \
    apt-get install -y --no-install-recommends \
      gcc gcc-multilib cmake make python3 python3-jinja2 ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# docker run --rm -v "$PWD":/src angr-ctf-build [x64|x86 ...]
# seed override: add -e ANGRCTF_SEED=alice
ENTRYPOINT ["/src/scripts/build.sh"]
