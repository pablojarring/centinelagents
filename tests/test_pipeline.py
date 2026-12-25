from pathlib import Path

import centinelagents.graph as graph_mod
from centinelagents.enrich import apply_enrichment
from centinelagents.models import AgentReview, AgentReviewBatch
from centinelagents.remediation import suggest_fix
from centinelagents.scanner import load_trivy_json, parse_trivy
from centinelagents.scoring import score_all

FIXTURE = Path(__file__).parent / "fixtures" / "trivy_sample.json"
KEV = {"CVE-2021-44228": {"cveID": "CVE-2021-44228", "knownRansomwareCampaignUse": "Known"}}
EPSS = {"CVE-2021-44228": {"epss": 0.944, "percentile": 0.999}, "CVE-2023-32681": {"epss": 0.02, "percentile": 0.6}}


def findings():
    return parse_trivy(load_trivy_json(FIXTURE))


def test_parse_dedupes_and_normalizes():
    fs = findings()
    assert len(fs) == 3
    log4j = next(f for f in fs if f.cve == "CVE-2021-44228")
    assert log4j.cvss == 10.0 and log4j.fixed_version == "2.15.0" and log4j.pkg_type == "pom"
    apt = next(f for f in fs if f.package == "apt")
    assert apt.fixed_version is None and not apt.has_fix


def test_kev_and_epss_drive_priority():
    ranked = score_all(apply_enrichment(findings(), KEV, EPSS))
    assert ranked[0].cve == "CVE-2021-44228"
    assert ranked[0].priority == "P1" and ranked[0].in_kev and ranked[0].kev_ransomware
    assert ranked[-1].package == "apt" and ranked[-1].priority == "P4"


def test_remediation_by_ecosystem():
    by_pkg = {f.package: suggest_fix(f) for f in findings()}
    assert 'pip install "requests>=2.31.0"' in by_pkg["requests"]
    assert "pom.xml" in by_pkg["org.apache.logging.log4j:log4j-core"]
    assert "Sin versión corregida" in by_pkg["apt"]


def _run(monkeypatch, llm=None, tmp_target="demo-app"):
    monkeypatch.setattr(graph_mod, "enrich", lambda fs, offline=False: (apply_enrichment(fs, KEV, EPSS), []))
    monkeypatch.setattr(graph_mod, "get_llm", lambda: llm)
    return graph_mod.build_graph().invoke({"target": tmp_target, "from_json": str(FIXTURE), "top": 5})


def test_graph_deterministic_report(monkeypatch):
    state = _run(monkeypatch)
    assert "# Informe de triage de vulnerabilidades" in state["report"]
    assert "CVE-2021-44228" in state["report"]
    assert "determinista" in state["report"]


class FakeLLM:
    """LLM falso: el agente intenta bajar Log4Shell a P3 y la regla KEV debe impedirlo."""

    def with_structured_output(self, schema, method):
        outer = self

        class Runner:
            def invoke(self, messages):
                return AgentReviewBatch(
                    reviews=[
                        AgentReview(cve="CVE-2021-44228", priority="P3", rationale="intento de bajar prioridad"),
                        AgentReview(cve="CVE-2023-32681", priority="P2", rationale="Afecta credenciales de proxy."),
                    ]
                )

        return Runner()

    def invoke(self, messages):
        class Msg:
            content = "Resumen generado por el agente."

        return Msg()


def test_graph_with_agent_respects_kev_rule(monkeypatch):
    state = _run(monkeypatch, llm=FakeLLM())
    by_cve = {f.cve: f for f in state["findings"]}
    assert by_cve["CVE-2021-44228"].priority == "P1"
    assert by_cve["CVE-2023-32681"].priority == "P2"
    assert by_cve["CVE-2023-32681"].rationale == "Afecta credenciales de proxy."
    assert state["executive_summary"] == "Resumen generado por el agente."


def test_llm_request_works_with_current_models(monkeypatch):
    """Regresión: `temperature` y la llamada a herramienta forzada son rechazadas por los modelos actuales."""
    import langchain.chat_models as chat_models

    from centinelagents.llm import get_llm, structured, text_of

    seen = {}
    monkeypatch.setenv("CENTINEL_MODEL", "anthropic:modelo")
    monkeypatch.setattr(chat_models, "init_chat_model", lambda model, **kw: seen.update(kw) or FakeLLM())
    llm = get_llm()
    assert "temperature" not in seen and seen["max_tokens"] >= 16000

    class Spy:
        def with_structured_output(self, schema, **kw):
            return kw

    assert structured(Spy(), AgentReviewBatch) == {"method": "json_schema"}
    message = type("M", (), {"content": [{"type": "thinking", "thinking": "x"}, {"type": "text", "text": " hola "}]})()
    assert text_of(message) == "hola" and text_of(llm.invoke([])) == "Resumen generado por el agente."
