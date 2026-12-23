# Disposable Playwright sandbox container for Safe Link Analyzer
# Build: docker build -t safelink-sandbox ./sandbox
#
# Network-level enforcement (run once on Docker host before scanning):
#   docker network create --driver bridge safelink-sandbox-net
#   # On Linux/WSL2 host, block private/link-local/metadata egress from that bridge:
#   #   iptables -I DOCKER-USER -i br-<id> -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,127.0.0.0/8,100.64.0.0/10 -j DROP
#   #   ip6tables -I DOCKER-USER -i br-<id> -d ::1/128,fc00::/7,fe80::/10,fd00:ec2::254/128 -j DROP

FROM mcr.microsoft.com/playwright/python:v1.49.1-jammy

# The Playwright Python base image includes browser binaries in /ms-playwright
# but requires installing the matching Python package explicitly.
RUN pip install --no-cache-dir playwright==1.49.1

# Create a dedicated non-root user (UID/GID 1001)
RUN groupadd --gid 1001 sandbox && \
    useradd --uid 1001 --gid 1001 --create-home --shell /bin/false sandbox

WORKDIR /app
COPY --chown=sandbox:sandbox worker.py /app/worker.py

# Never run as root
USER 1001:1001

# Ensure no unexpected cache/download paths are writable
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/sandbox

ENTRYPOINT ["python", "/app/worker.py"]
