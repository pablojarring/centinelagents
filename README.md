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

## Arquitectura (propuesta)

```
 repo / imagen
      │
  [Escáner] ── Trivy, Semgrep
      │  hallazgos (JSON)
  [Enriquecedor] ── NVD, CISA KEV, EPSS
      │
  [Agente de priorización] ── LLM + herramientas
      │
  [Agente de remediación] ── propone parche / PR
      │
  [Agente de reporte] ── informe Markdown / PDF
```

## Roadmap

- [ ] Esqueleto del proyecto (Python, CLI, Docker)
- [ ] Integración con Trivy y normalización de hallazgos
- [ ] Enriquecimiento con CISA KEV y EPSS
- [ ] Agente de priorización
- [ ] Agente de remediación con pull requests
- [ ] Informe para gerencia y equipo técnico
- [ ] Despliegue en Kubernetes

## Uso responsable

CentinelAgents es una herramienta defensiva. Úsala solo sobre sistemas y código que te pertenecen o que tienes autorización para analizar.
