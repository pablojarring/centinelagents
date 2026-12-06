# CentinelAgents

Agentes de IA para el **triage de vulnerabilidades**. CentinelAgents escanea un repositorio o una imagen Docker, prioriza los CVE según su riesgo real para la organización, propone la corrección y genera un informe listo para el equipo de seguridad.

> Estado: en desarrollo inicial.

## Problema

Los escáneres de vulnerabilidades devuelven cientos de hallazgos, y casi todos aparecen como "críticos". Los equipos de seguridad pierden tiempo decidiendo qué corregir primero, y muchas vulnerabilidades que sí se están explotando en el mundo real quedan en la cola. En Ecuador, la Ley Orgánica para el Fortalecimiento de la Ciberseguridad (vigente desde mayo de 2026) suma la obligación de gestionar riesgos y mitigar vulnerabilidades de forma documentada.

## Qué hace

1. **Escanea**: ejecuta escáneres abiertos (Trivy, Semgrep) sobre un repositorio o una imagen Docker.
2. **Enriquece**: cruza cada CVE con fuentes públicas: severidad CVSS, el catálogo CISA KEV (vulnerabilidades explotadas activamente) y la probabilidad de explotación EPSS.
3. **Prioriza**: un agente evalúa el contexto (¿el paquete vulnerable se usa de verdad?, ¿está expuesto?) y ordena los hallazgos por riesgo real, explicando su razonamiento.
4. **Corrige**: un agente propone el parche (actualizar la dependencia, cambiar la imagen base) y puede abrir un pull request.
5. **Reporta**: genera un informe para gerencia y para el equipo técnico, con trazabilidad de cada decisión.

## Arquitectura

El flujo es un grafo de [LangGraph](https://www.langchain.com/langgraph):

```
 repo / imagen
      │
  [escanear] ── Trivy
      │  hallazgos normalizados y sin duplicados
  [enriquecer] ── CISA KEV, FIRST EPSS
      │
  [priorizar] ── puntaje de riesgo determinista + revisión del agente (LLM)
      │
  [remediar] ── corrección sugerida según el ecosistema (pip, npm, Maven, Go, SO…)
      │
  [parchear] ── (opcional) aplica la corrección en una rama y abre un pull request
      │
  [reportar] ── resumen ejecutivo del agente + informe Markdown
```

**Diseño seguro por defecto:** el agente parte de un puntaje de riesgo calculado con reglas transparentes y solo puede ajustarlo. Un CVE que está en CISA KEV nunca baja de P1, aunque el modelo lo sugiera. Sin LLM configurado, todo funciona en modo determinista.

### Puntaje de riesgo (0–100)

| Factor | Puntos |
|---|---|
| Severidad técnica (CVSS × 5) | hasta 50 |
| Está en CISA KEV (explotación activa) | +30 |
| Usado en campañas de ransomware | +5 |
| Probabilidad de explotación EPSS | hasta 10 |
| Tiene versión corregida | +5 |

P1 = en KEV o ≥ 55 · P2 ≥ 40 · P3 ≥ 25 · P4 el resto.

## Instalación

```bash
git clone https://github.com/pablojarring/centinelagents
cd centinelagents
pip install -e ".[anthropic,openai,dev]"
```

Necesitas [Trivy](https://trivy.dev) para escanear (o usa `--from-json` con un reporte ya generado).

### Configurar el modelo (opcional)

Copia `.env.example` a `.env`, exporta las variables y elige el modelo con el formato `proveedor:modelo`:

```bash
export CENTINEL_MODEL="anthropic:claude-sonnet-5-5"   # o openai:<modelo>
export ANTHROPIC_API_KEY="..."
```

## Uso

```bash
# Repositorio o carpeta local
centinel scan ./mi-proyecto

# Imagen Docker
centinel scan python:3.9-slim --image

# Reporte de Trivy existente, sin consultar fuentes externas
centinel scan demo --from-json tests/fixtures/trivy_sample.json --offline --top 5
```

### Corrección automática con pull request

```bash
# Aplica las correcciones en una rama nueva con su commit
centinel scan ./mi-proyecto --fix

# Además sube la rama y abre el pull request (requiere `gh auth login`)
centinel scan ./mi-proyecto --open-pr
```

El agente de remediación actualiza `requirements*.txt`, `package.json` y `pom.xml`, siempre hacia la versión corregida más alta que pidan los CVE del paquete. Trabaja en una rama nueva, no toca archivos con cambios sin guardar, nunca hace force-push y deja listado lo que requiere revisión manual (paquetes del sistema operativo, dependencias transitivas o versiones definidas por propiedades de Maven). El PR incluye la tabla de CVE corregidos, su prioridad y si están en CISA KEV.

El informe queda en `reports/informe.md`. El comando termina con código 1 si hay hallazgos P1, así que puede usarse como control en un pipeline de CI/CD.

### Con Docker

```bash
docker build -t centinelagents .
docker run --rm -v "$PWD:/work" -e CENTINEL_MODEL -e ANTHROPIC_API_KEY centinelagents scan /work
```

## Pruebas

```bash
pytest -q
```

## Roadmap

- [x] Esqueleto del proyecto (Python, CLI, Docker, CI)
- [x] Integración con Trivy y normalización de hallazgos
- [x] Enriquecimiento con CISA KEV y EPSS
- [x] Agente de priorización con reglas de seguridad
- [x] Informe con resumen ejecutivo para gerencia y plan técnico
- [x] Agente de remediación que abre pull requests (pip, npm, Maven)
- [ ] Análisis de alcance: ¿el código usa de verdad la función vulnerable?
- [ ] Integración con Semgrep (vulnerabilidades en código propio)
- [ ] Informe en PDF y mapeo a obligaciones de la Ley de Ciberseguridad
- [ ] Despliegue como servicio en Kubernetes

## Uso responsable

CentinelAgents es una herramienta defensiva. Úsala solo sobre sistemas y código que te pertenecen o que tienes autorización para analizar.
