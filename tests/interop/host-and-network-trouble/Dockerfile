FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-grpcio python3-protobuf iproute2 iptables openssl \
    && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/generated:/tests/interop/daemon-comparison:/tests/support
WORKDIR /tests/interop/host-and-network-trouble
