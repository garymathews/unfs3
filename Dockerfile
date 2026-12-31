FROM debian:13-slim AS toolchain

RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake bison build-essential ca-certificates flex \
    libtirpc-dev pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 builder \
    && mkdir /src /build \
    && chown builder:builder /src /build

USER builder
WORKDIR /build

FROM toolchain AS build
COPY --chown=builder:builder . /src
RUN cd /src && ./bootstrap \
    && cd /build && /src/configure --prefix=/home/builder/unfs3 \
    && make -j2 && make check && make install

CMD ["make", "check"]
