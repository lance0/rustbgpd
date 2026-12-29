"""Build or pull the images used by the other-speakers lab."""
import subprocess

BASE = 'python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016'
BOOKWORM = 'debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e'
TRIXIE = 'debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2'
PYTHON = 'python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f'
GOLANG = 'golang:1.24-bookworm@sha256:1a6d4452c65dea36aac2e2d606b01b4a029ec90cc1ae53890540ce6173ea77ac'

PULLS = {
    'ghcr.io/rare-freertr/freertr-containerlab@sha256:856254eb8dfb0e4c1d5fa0011d9a98b6e151eb0338c238bcad6663602cf8b492',
    'ghcr.io/holo-routing/holo-bundle@sha256:09cc386bc0cd3289da1f31d7d684ba8a7b0cf5e44e95faa0d2db9d6eadc9c0fe',
    BASE,
}

BUILDS = {
    'rustbgpd-older-exa:4.2.25': f'''FROM {BASE}
RUN python3 - <<'__PY__'
import hashlib, urllib.request
url = "https://files.pythonhosted.org/packages/ec/b0/858e9386a92815babb68b3e0c7db4102eebb94dcca2e8b185decb50b21e8/exabgp-4.2.25.tar.gz"
data = urllib.request.urlopen(url, timeout=120).read()
assert hashlib.sha256(data).hexdigest() == "df47e3bdeda6beb517c67b444ae69e5beb4bb437579e9239b1b5400ce6eb21eb"
open("/tmp/exabgp-4.2.25.tar.gz", "wb").write(data)
__PY__
RUN pip install --no-cache-dir --no-deps /tmp/exabgp-4.2.25.tar.gz && rm -f /tmp/exabgp-4.2.25.tar.gz
''',
    'rustbgpd-older-exa:5.0.15': f'''FROM {BASE}
RUN python3 - <<'__PY__'
import hashlib, urllib.request
url = "https://github.com/Exa-Networks/exabgp/releases/download/5.0.15/exabgp-5.0.15.pyz"
data = urllib.request.urlopen(url, timeout=120).read()
assert hashlib.sha256(data).hexdigest() == "543a8831a38d5896d818a5a6bcd2deeed771efd2d83dc8ba3ec7d293b21a272e"
open("/usr/local/bin/exabgp.pyz", "wb").write(data)
__PY__
RUN chmod +x /usr/local/bin/exabgp.pyz && ln -s /usr/local/bin/exabgp.pyz /usr/local/bin/exabgp
''',
    'rustbgpd-older-yabgp:1.0.0': f'''FROM {PYTHON}
RUN python3 - <<'__PY__'
import hashlib, io, tarfile, urllib.request
url = "https://github.com/smartbgp/yabgp/archive/refs/tags/v1.0.0.tar.gz"
data = urllib.request.urlopen(url, timeout=120).read()
assert hashlib.sha256(data).hexdigest() == "6fad45c24bb569a4a1a1c58e45a5d4c630d4cd0399b2500e5f4c6ea74e6112ad"
tarfile.open(fileobj=io.BytesIO(data), mode="r:gz").extractall("/tmp")
__PY__
RUN pip install --no-cache-dir /tmp/yabgp-1.0.0
''',
    'rustbgpd-older-bng:1.3.0': f'''FROM {TRIXIE}
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl iproute2 procps && \\
    curl -fsSL https://github.com/rtbrick/bngblaster/releases/download/1.3.0/bngblaster-1.3.0-trixie_amd64.deb -o /tmp/bng.deb && \\
    echo "0cd322030facc123a3f01c62899445e7b9878e065eac14d980ebac9136ec3b54  /tmp/bng.deb" | sha256sum -c - && \\
    apt-get install -y --no-install-recommends /tmp/bng.deb && rm -rf /var/lib/apt/lists/* /tmp/bng.deb
''',
    'rustbgpd-older-bio-rd:0.1.10': f'''FROM {GOLANG} AS build
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://github.com/bio-routing/bio-rd/archive/refs/tags/v0.1.10.tar.gz -o /tmp/bio.tar.gz && \\
    echo "4f5c8ab5fd1ec67a27a3cfa3fe5d8cd968b2a204887ab913eb2ea07a0945f75a  /tmp/bio.tar.gz" | sha256sum -c - && \
    mkdir -p /src && tar -xzf /tmp/bio.tar.gz -C /src
WORKDIR /src/bio-rd-0.1.10
RUN go build -o /out/bio-rd ./cmd/bio-rd && go build -o /out/bio-rdc ./cmd/bio-rdc
FROM {BOOKWORM}
COPY --from=build /out/bio-rd /usr/local/bin/bio-rd
COPY --from=build /out/bio-rdc /usr/local/bin/bio-rdc
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ca-certificates && rm -rf /var/lib/apt/lists/*
''',
}


def ensure(ref):
    if subprocess.run(['docker', 'image', 'inspect', ref], capture_output=True).returncode == 0:
        return ref
    if ref in BUILDS:
        subprocess.run(['docker', 'build', '-t', ref, '-'], input=BUILDS[ref], text=True, check=True)
    elif ref in PULLS or '@sha256:' in ref:
        subprocess.run(['docker', 'pull', ref], check=True)
    else:
        raise RuntimeError('unknown image ' + ref)
    return ref
