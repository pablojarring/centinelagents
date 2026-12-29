# CentinelAgents image with Trivy included.
# Pin TRIVY_IMAGE to a verified version (tag or digest) before using it in production.
ARG TRIVY_IMAGE=aquasec/trivy:latest
FROM ${TRIVY_IMAGE} AS trivy

FROM python:3.12-slim
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# git: repository inventory and --fix branches. openssh-client: servers and repositories over SSH. The repository is mounted with another owner, hence safe.directory.
RUN apt-get update && apt-get install -y --no-install-recommends git openssh-client && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*'
RUN pip install --no-cache-dir ".[anthropic,openai,aws,google,ollama,pqc]" \
    && useradd --create-home centinel
USER centinel
WORKDIR /work
ENTRYPOINT ["centinel"]
CMD ["--help"]
