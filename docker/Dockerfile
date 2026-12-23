# ── Stage 1: Dependencies ───────────────────────────────────────────────────
# Base image pinned by digest; Dependabot (docker ecosystem) proposes updates.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS deps

WORKDIR /app

# Install only what we need to build
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install kubectl: pinned version, checksum verified against the values below
# (not fetched at build time), for the build platform's architecture.
ARG KUBECTL_VERSION=v1.38.0
ARG KUBECTL_SHA256_AMD64=1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd
ARG KUBECTL_SHA256_ARM64=221b7e17e75568a6b65f8c73e8c2db5392784c0083328b83e9c80e603817eee0
ARG TARGETARCH=amd64
RUN case "$TARGETARCH" in \
        amd64) sha="$KUBECTL_SHA256_AMD64" ;; \
        arm64) sha="$KUBECTL_SHA256_ARM64" ;; \
        *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && curl -fsSLo kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" \
    && echo "${sha}  kubectl" | sha256sum -c - \
    && chmod +x kubectl \
    && mv kubectl /usr/local/bin/

# Install exactly the locked versions; every download must match its recorded
# sha256 and nothing outside the lock is pulled in (#121). Regenerate the lock
# with scripts/lock.sh after changing requirements.txt.
COPY requirements.lock .
RUN pip install --no-cache-dir --user --require-hashes --no-deps -r requirements.lock


# ── Stage 2: Runtime ─────────────────────────────────────────────────────────
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS runtime

WORKDIR /app

# Apply Debian security updates released after the base image was built.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# The app never runs pip: its packages are copied in from the deps stage. Remove the
# base image's pip (and ensurepip's bundled wheel) so the packages pip vendors, which
# Trivy reads from pip's SBOM, are not shipped in the runtime image.
RUN python -m pip uninstall -y pip setuptools wheel \
    && rm -rf /usr/local/lib/python3*/ensurepip

# Copy kubectl
COPY --from=deps /usr/local/bin/kubectl /usr/local/bin/kubectl

# Copy installed packages
COPY --from=deps /root/.local /home/appuser/.local

# Non-root user
RUN useradd -m -u 1000 appuser

# Copy application
COPY --chown=appuser:appuser . .

# Data directory for STORAGE_PROVIDER=local. A new volume mounted here takes this
# owner and mode, so the non-root agent can write to it.
RUN mkdir -p /app/data && chown appuser:appuser /app/data && chmod 700 /app/data

USER appuser

ENV PATH=/home/appuser/.local/bin:$PATH
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1
ENV PORT=8000

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# One worker by default: the default in-memory storage is private to each process,
# so a second worker would accept webhooks and approvals it can never act on (#224).
# Set WEB_CONCURRENCY > 1 only with shared storage (STORAGE_PROVIDER=s3/gcs/azure/minio).
ENV WEB_CONCURRENCY=1
CMD ["sh", "-c", "exec uvicorn api.server:app --host 0.0.0.0 --port \"${PORT:-8000}\" --workers \"${WEB_CONCURRENCY:-1}\""]
