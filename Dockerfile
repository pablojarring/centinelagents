# Imagen de CentinelAgents con Trivy incluido.
# Fija TRIVY_IMAGE a una versión verificada (tag o digest) antes de usarla en producción.
ARG TRIVY_IMAGE=aquasec/trivy:latest
FROM ${TRIVY_IMAGE} AS trivy

FROM python:3.12-slim
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# git: inventario del repositorio y ramas de --fix. El repositorio se monta con otro dueño, por eso safe.directory.
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*'
RUN pip install --no-cache-dir ".[anthropic,openai,pqc]" \
    && useradd --create-home centinel
USER centinel
WORKDIR /work
ENTRYPOINT ["centinel"]
CMD ["--help"]
