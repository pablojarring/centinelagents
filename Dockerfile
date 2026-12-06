# Imagen de CentinelAgents con Trivy incluido.
# Fija TRIVY_IMAGE a una versión verificada (tag o digest) antes de usarla en producción.
ARG TRIVY_IMAGE=aquasec/trivy:latest
FROM ${TRIVY_IMAGE} AS trivy

FROM python:3.12-slim
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[anthropic,openai]" \
    && useradd --create-home centinel
USER centinel
WORKDIR /work
ENTRYPOINT ["centinel"]
CMD ["--help"]
