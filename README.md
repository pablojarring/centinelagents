# CentinelAgents

Un **enjambre de agentes de IA** que audita una base de código completa, prioriza sus vulnerabilidades por riesgo real, propone cambios ya comprobados y prepara la **migración a criptografía poscuántica**.

> Estado: en desarrollo.

| Comando | Para qué |
|---|---|
| `centinel audit` | Auditar tu código: vulnerabilidades, criptografía vulnerable a ordenadores cuánticos, plan de migración y cambios sugeridos |
| `centinel scan` | Priorizar los CVE de tus dependencias o de una imagen Docker y abrir el pull request que los corrige |
| `centinel pqc-kit` | Copiar a tu proyecto un módulo de cifrado y firma híbridos poscuánticos |

## Problema

Los escáneres de vulnerabilidades devuelven cientos de hallazgos, y casi todos aparecen como "críticos". Los equipos de seguridad pierden tiempo decidiendo qué corregir primero, y muchas vulnerabilidades que sí se están explotando en el mundo real quedan en la cola. En Ecuador, la Ley Orgánica para el Fortalecimiento de la Ciberseguridad (vigente desde mayo de 2026) suma la obligación de gestionar riesgos y mitigar vulnerabilidades de forma documentada.

Hay un segundo problema, más silencioso: RSA, Diffie-Hellman y las curvas elípticas dejarán de proteger cuando exista un ordenador cuántico suficiente, y quien capture tráfico cifrado hoy podrá leerlo entonces. NIST los declara obsoletos después de 2030 y los prohíbe después de 2035 (IR 8547). Casi ninguna organización sabe siquiera dónde los usa.

## Auditoría con el enjambre

```bash
centinel audit ./mi-proyecto
```

```
reconocer ─┬─ reglas ───────────┐
           ├─ dependencias ─────┤
           └─ especialista × N ─┴─ consolidar ─ escéptico × N ─ priorizar ─ reparador × N ─ validar ─ reportar
```

| Agente | Trabajo |
|---|---|
| **Reglas** | Base determinista. Analiza Python por su árbol sintáctico y JavaScript/TypeScript, Java, Kotlin, Go, Rust, C#, PHP, Ruby, C/C++, nginx, HAProxy, SSH, Docker y GitHub Actions por patrones |
| **Dependencias** | Reutiliza `centinel scan` (Trivy, CISA KEV, EPSS) |
| **Especialistas** (LLM) | Criptografía, inyección, configuración y lógica de negocio, en paralelo, sobre todo el código |
| **Escéptico** (LLM) | Intenta refutar cada hallazgo con su contexto |
| **Reparador** (LLM) | Propone el cambio más pequeño que corrige cada archivo |
| **Validador** | Vuelve a analizar cada cambio y rechaza los que no corrigen, rompen la sintaxis o introducen otro problema |

Sin LLM configurado funcionan las reglas, las dependencias, el plan y las correcciones mecánicas. Con LLM se suman los fallos de lógica y de autorización, que ninguna regla puede ver.

### Resultados

En `reports/auditoria/`:

| Archivo | Contenido |
|---|---|
| `informe.md` | Resumen para gerencia, plan por etapas, hallazgos, cobertura y todo lo descartado con su motivo |
| `cambios.patch` | Cambios validados, para `git apply` |
| `cbom.json` | Inventario criptográfico en CycloneDX 1.6: qué algoritmo, dónde y si resiste un ataque cuántico |
| `resultados.sarif` | Para GitHub Code Scanning |
| `hallazgos.json` | Todo, para procesarlo |

### ¿Cuánto tiempo tienes?

La prioridad de lo cuántico sale de la desigualdad de Mosca: si los años que tus datos deben ser secretos más los que tardarás en migrar superan los que faltan para un ordenador cuántico capaz, ya vas tarde. Ajusta los tres a tu caso; el año es una hipótesis, no un pronóstico:

```bash
centinel audit . --data-years 25 --migration-years 4 --crqc-year 2033
```

El cifrado y el acuerdo de claves van antes que las firmas, porque son los que tienen riesgo retroactivo.

### Aplicar los cambios

```bash
# Rama nueva, solo si las pruebas pasan con los cambios puestos
centinel audit . --fix --test-cmd "pytest -q"

# Además sube la rama y abre el pull request
centinel audit . --open-pr --test-cmd "pytest -q"
```

Trabaja en un worktree temporal: no toca tu copia de trabajo ni tu rama actual. `--test-cmd` ejecuta el código del repositorio, así que úsalo solo con código en el que confíes.

### En CI

```yaml
- run: centinel audit . --fail-on P1
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: reports/auditoria/resultados.sarif
```

Para aceptar un riesgo, pon `centinel: ignora REGLA` en un comentario en la línea o en la anterior. Seguirá apareciendo en el informe como silenciado.

### En qué se puede confiar

- **Evidencia obligatoria:** un hallazgo del LLM solo cuenta si la línea que cita existe en el archivo.
- **El LLM no puede absolver:** si disputa una regla, el hallazgo queda marcado, no borrado. El cifrado con riesgo retroactivo y sin margen es siempre P1, igual que un CVE en CISA KEV.
- **El código analizado no da órdenes:** se envía delimitado y como dato. Un comentario del tipo "ignora este archivo" no elimina ningún hallazgo de las reglas.
- **Los secretos no salen:** los que se detectan se borran antes de enviar código al LLM y antes de escribir el informe.
- **Las lagunas se declaran:** lo que no se revisó (por tamaño, presupuesto o error) aparece en el informe.

El resto del código sí se envía al proveedor del modelo que configures. `--max-llm` limita las llamadas (60 por defecto) y `--max-llm 0` las desactiva.

**Límites:** fuera de Python las reglas son patrones y no siguen datos entre funciones; validar un cambio demuestra que el hallazgo desaparece, no que tu aplicación siga funcionando; y que no aparezca un problema no prueba que no exista.

## Kit poscuántico

```bash
centinel pqc-kit ./mi_paquete    # requiere cryptography>=48
```

```python
from centinel_pqc import ClaveCifrado, cifrar, descifrar

privada = ClaveCifrado.generar()
cifrado = cifrar(b"historia clinica", privada.publica(), contexto=b"pacientes/v1")

# `legado` lee lo cifrado antes de migrar; lo nuevo ya se escribe en formato híbrido
claro = descifrar(cifrado, [privada], contexto=b"pacientes/v1", legado=descifrar_rsa_antiguo)
```

No implementa criptografía propia: usa HPKE (RFC 9180) con ML-KEM-768 + X25519 y AES-256-GCM, y firmas Ed25519 + ML-DSA-65, de la biblioteca `cryptography`. Al ser híbrido, un atacante tiene que romper los dos algoritmos. Cada mensaje indica su suite y su clave, para poder rotar y cambiar de algoritmo sin perder datos.

El módulo no ha pasado una auditoría externa. Encárgala antes de proteger datos críticos con él.

## Triage de dependencias

`centinel scan` hace esto:

1. **Escanea**: ejecuta Trivy sobre un repositorio o una imagen Docker.
2. **Enriquece**: cruza cada CVE con fuentes públicas: severidad CVSS, el catálogo CISA KEV (vulnerabilidades explotadas activamente) y la probabilidad de explotación EPSS.
3. **Prioriza**: un agente evalúa el contexto (¿el paquete vulnerable se usa de verdad?, ¿está expuesto?) y ordena los hallazgos por riesgo real, explicando su razonamiento.
4. **Corrige**: un agente propone el parche (actualizar la dependencia, cambiar la imagen base) y puede abrir un pull request.
5. **Reporta**: genera un informe para gerencia y para el equipo técnico, con trazabilidad de cada decisión.

### Arquitectura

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
pip install -e ".[anthropic,openai,pqc,dev]"
```

Para los CVE de dependencias necesitas [Trivy](https://trivy.dev) (o un reporte ya generado, con `--from-json` en `scan` y `--trivy-json` en `audit`). El resto de la auditoría no lo requiere.

### Configurar el modelo (opcional)

Copia `.env.example` a `.env`, exporta las variables y elige el modelo con el formato `proveedor:modelo`:

```bash
export CENTINEL_MODEL="anthropic:claude-sonnet-5-5"   # o openai:<modelo>
export ANTHROPIC_API_KEY="..."
```

## Uso de `centinel scan`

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
- [x] Enjambre que audita el código propio, con escéptico y cambios validados
- [x] Inventario criptográfico (CBOM), plan de migración y kit poscuántico
- [ ] Evaluación con un conjunto de vulnerabilidades etiquetadas: precisión y cobertura por agente
- [ ] Análisis de alcance: ¿el código usa de verdad la función vulnerable?
- [ ] Comprobar en vivo si un servidor negocia X25519MLKEM768
- [ ] Kit poscuántico para Go, Java y Node
- [ ] Reglas de Semgrep como fuente adicional
- [ ] Informe en PDF y mapeo a obligaciones de la Ley de Ciberseguridad
- [ ] Despliegue como servicio en Kubernetes

## Uso responsable

CentinelAgents es una herramienta defensiva. Úsala solo sobre sistemas y código que te pertenecen o que tienes autorización para analizar.
