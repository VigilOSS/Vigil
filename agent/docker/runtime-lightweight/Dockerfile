FROM kalilinux/kali-rolling@sha256:dddc31e0f4bc57b4b91e9027762544506bf91c7cdd7ff52104daaa4449b4c726
ARG INSTALL_VERSION_STAMP=2026.10.09-public-release
LABEL vigil.install-versions="${INSTALL_VERSION_STAMP}"

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG APT_PACKAGES="nmap whatweb bind9-dnsutils iputils-ping whois ffuf gobuster wfuzz dirb sqlmap hydra john hashcat nuclei subfinder curl wget jq ripgrep unzip python3 python3-dev python3-pip python3-venv netcat-openbsd openssl chromium chromium-driver sublist3r testssl.sh proxychains4 openssh-client socat tcpdump tmux ruby-full golang-go dtach libxml2-utils sudo tini rlwrap wordlists seclists nikto strace build-essential git"
ARG CURL_RETRY_FLAGS="--retry 5 --retry-delay 2 --retry-all-errors"
ARG PIP_VERSION=26.0.1
ARG EVIL_WINRM_VERSION=3.9
ARG RESPONDER_REF=fb29fe25db9135a9487c961783254b56a20f58ac
ARG IMPACKET_VERSION=0.13.0
ARG MITM6_VERSION=0.3.0
ARG DPAPICK3_VERSION=0.7.1
ARG AIOQUIC_VERSION=1.2.0
ARG FLASK_VERSION=3.1.2
ARG BOTO3_VERSION=1.43.39
# Probe-script libraries for the runtime `python3` (the offsec venv, first on
# PATH): HTTP, async HTTP/WebSocket, and a synchronous WebSocket client.
ARG REQUESTS_VERSION=2.34.2
ARG AIOHTTP_VERSION=3.14.5
ARG WEBSOCKET_CLIENT_VERSION=1.9.2
ARG CHISEL_VERSION=1.11.4
ARG LIGOLO_VERSION=0.8.2
ARG PWNCAT_VL_VERSION=0.6.2
ARG NUCLEI_VERSION=v3.7.1
ARG KATANA_VERSION=v1.5.0
ARG HTTPX_VERSION=v1.9.0
ARG DNSX_VERSION=v1.2.3
ARG GAU_VERSION=v2.2.4
ARG DALFOX_VERSION=v2.12.0
ARG PUREDNS_VERSION=v2.1.1
ARG FEROXBUSTER_VERSION=2.13.1
ARG TRUFFLEHOG_VERSION=3.94.3
ARG JSLUICE_VERSION=v0.0.0-20240110145140-0ddfab153e06
ARG ARJUN_VERSION=2.2.7

ENV DEBIAN_FRONTEND=noninteractive
ENV PATH="/opt/Responder:/opt/offsec-venv/bin:/opt/pwncat-venv/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends $APT_PACKAGES \
    && apt-get clean \
    && find /var/lib/apt/lists -type f -delete

RUN gem install evil-winrm -v "${EVIL_WINRM_VERSION}" --no-document
RUN git init /opt/Responder && \
    git -C /opt/Responder remote add origin https://github.com/lgandx/Responder.git && \
    git -C /opt/Responder fetch --depth 1 origin "${RESPONDER_REF}" && \
    git -C /opt/Responder checkout --detach FETCH_HEAD
RUN python3 -m venv /opt/offsec-venv && \
    /opt/offsec-venv/bin/pip install --no-cache-dir "pip==${PIP_VERSION}" && \
    /opt/offsec-venv/bin/pip install --no-cache-dir \
      "impacket==${IMPACKET_VERSION}" \
      "mitm6==${MITM6_VERSION}" \
      "dpapick3==${DPAPICK3_VERSION}" \
      "aioquic==${AIOQUIC_VERSION}" \
      "flask==${FLASK_VERSION}" \
      "boto3==${BOTO3_VERSION}" \
      "requests==${REQUESTS_VERSION}" \
      "aiohttp==${AIOHTTP_VERSION}" \
      "websocket-client==${WEBSOCKET_CLIENT_VERSION}" && \
    /opt/offsec-venv/bin/python -c "import requests, aiohttp, websocket"
RUN arch="$(dpkg --print-architecture)" && \
    case "$arch" in \
      amd64) release_arch=amd64 ;; \
      arm64) release_arch=arm64 ;; \
      *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; \
    esac && \
    curl -fsSL $CURL_RETRY_FLAGS "https://github.com/jpillora/chisel/releases/download/v${CHISEL_VERSION}/chisel_${CHISEL_VERSION}_linux_${release_arch}.gz" \
    | gunzip > /usr/local/bin/chisel && chmod +x /usr/local/bin/chisel
RUN arch="$(dpkg --print-architecture)" && \
    case "$arch" in \
      amd64) release_arch=amd64 ;; \
      arm64) release_arch=arm64 ;; \
      *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; \
    esac && \
    mkdir -p /tmp/ligolo && \
    curl -fsSL $CURL_RETRY_FLAGS "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_VERSION}/ligolo-ng_proxy_${LIGOLO_VERSION}_linux_${release_arch}.tar.gz" \
      | tar xzf - -C /tmp/ligolo && \
    find /tmp/ligolo -type f -perm /111 -exec mv {} /usr/local/bin/ligolo-proxy \; && \
    chmod +x /usr/local/bin/ligolo-proxy && \
    rm -rf /tmp/ligolo
RUN python3 -m venv /opt/pwncat-venv && \
    /opt/pwncat-venv/bin/pip install --no-cache-dir "pip==${PIP_VERSION}" && \
    /opt/pwncat-venv/bin/pip install --no-cache-dir "pwncat-vl==${PWNCAT_VL_VERSION}" && \
    ln -sf /opt/pwncat-venv/bin/pwncat-vl /usr/local/bin/pwncat && \
    ln -sf /opt/pwncat-venv/bin/pwncat-vl /usr/local/bin/pwncat-vl
RUN python3 -m venv /opt/arjun-venv && \
    /opt/arjun-venv/bin/pip install --no-cache-dir "pip==${PIP_VERSION}" && \
    /opt/arjun-venv/bin/pip install --no-cache-dir "arjun==${ARJUN_VERSION}" && \
    ln -sf /opt/arjun-venv/bin/arjun /usr/local/bin/arjun
# Harden Arjun: one endpoint returning 4xx/5xx (an upstream `request.status_code`
# typo on a dict) or any per-URL error otherwise aborts an entire `-i` batch, since
# main() catches only KeyboardInterrupt. Fixes the typo + wraps the per-URL call so
# a bad endpoint is skipped, not fatal. Idempotent — see runtime-full for rationale.
COPY agent/docker/patches/arjun-batch-resilience.py /tmp/arjun-batch-resilience.py
RUN ARJUN_PY=/opt/arjun-venv/bin/python; \
    "$ARJUN_PY" /tmp/arjun-batch-resilience.py \
      "$("$ARJUN_PY" -c 'import importlib.util as u; print(u.find_spec("arjun.__main__").origin)')" && \
    rm -f /tmp/arjun-batch-resilience.py
RUN GOPATH=/root/go go install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION}" && \
    cp /root/go/bin/nuclei /usr/local/bin/nuclei && \
    GO111MODULE=on GOPATH=/root/go go install "github.com/projectdiscovery/katana/cmd/katana@${KATANA_VERSION}" && \
    cp /root/go/bin/katana /usr/local/bin/katana && \
    GOPATH=/root/go go install "github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION}" && \
    cp /root/go/bin/httpx /usr/local/bin/httpx && \
    GOPATH=/root/go go install "github.com/projectdiscovery/dnsx/cmd/dnsx@${DNSX_VERSION}" && \
    cp /root/go/bin/dnsx /usr/local/bin/dnsx && \
    GOPATH=/root/go go install "github.com/lc/gau/v2/cmd/gau@${GAU_VERSION}" && \
    cp /root/go/bin/gau /usr/local/bin/gau && \
    GOPATH=/root/go go install "github.com/hahwul/dalfox/v2@${DALFOX_VERSION}" && \
    cp /root/go/bin/dalfox /usr/local/bin/dalfox && \
    GOPATH=/root/go go install "github.com/d3mondev/puredns/v2@${PUREDNS_VERSION}" && \
    cp /root/go/bin/puredns /usr/local/bin/puredns && \
    GOPATH=/root/go go install "github.com/BishopFox/jsluice/cmd/jsluice@${JSLUICE_VERSION}" && \
    cp /root/go/bin/jsluice /usr/local/bin/jsluice && \
    rm -rf /root/go
RUN arch="$(dpkg --print-architecture)" && \
    case "$arch" in \
      amd64) ferox_arch=x86_64 ;; \
      arm64) ferox_arch=aarch64 ;; \
      *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; \
    esac && \
    mkdir -p /tmp/ferox && \
    curl -fsSL $CURL_RETRY_FLAGS "https://github.com/epi052/feroxbuster/releases/download/v${FEROXBUSTER_VERSION}/${ferox_arch}-linux-feroxbuster.zip" \
    -o /tmp/ferox/ferox.zip && unzip -q /tmp/ferox/ferox.zip -d /tmp/ferox && \
    mv /tmp/ferox/feroxbuster /usr/local/bin/feroxbuster && chmod +x /usr/local/bin/feroxbuster && rm -rf /tmp/ferox
RUN arch="$(dpkg --print-architecture)" && \
    case "$arch" in \
      amd64) th_arch=amd64 ;; \
      arm64) th_arch=arm64 ;; \
      *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; \
    esac && \
    curl -fsSL $CURL_RETRY_FLAGS "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${th_arch}.tar.gz" \
      | tar -xzf - -C /usr/local/bin trufflehog && \
    chmod +x /usr/local/bin/trufflehog

# Match runtime-full's pinned AWS CLI v2 surface. Kali rolling does not
# currently publish an awscli package candidate.
ARG AWS_CLI_VERSION=2.36.10
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) \
        aws_arch=x86_64; \
        aws_sha256=f6bf7f19f584a1b32b50217f357f2a5877204cf6f703fec8036cd774932383dd \
        ;; \
      arm64) \
        aws_arch=aarch64; \
        aws_sha256=8435364a5a09004a644340131c720e081823023f9c69d5fd15f9bc650fb662fc \
        ;; \
      *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL $CURL_RETRY_FLAGS \
      "https://awscli.amazonaws.com/awscli-exe-linux-${aws_arch}-${AWS_CLI_VERSION}.zip" \
      -o /tmp/awscliv2.zip; \
    echo "${aws_sha256}  /tmp/awscliv2.zip" | sha256sum -c -; \
    unzip -q /tmp/awscliv2.zip -d /tmp; \
    /tmp/aws/install --bin-dir /usr/local/bin --install-dir /usr/local/aws-cli; \
    aws --version; \
    rm -rf /tmp/aws /tmp/awscliv2.zip
LABEL vigil.install-versions="${INSTALL_VERSION_STAMP}-awscli-${AWS_CLI_VERSION}"

RUN ln -sf /usr/share/wordlists /wordlists && \
    ln -sf /usr/share/seclists /seclists

# Lightweight image is dev-only; massdns/cero/alterx/asnmap/bbot/shuffledns omitted to keep iteration fast.
RUN mkdir -p /data
RUN printf '%s\n' 'export PATH="/opt/Responder:/opt/offsec-venv/bin:/opt/pwncat-venv/bin:$PATH"' > /etc/profile.d/vigil-path.sh

WORKDIR /engagement
ENTRYPOINT ["/usr/bin/tini","--"]
CMD ["bash"]
