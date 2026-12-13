"""Gerador de dossie de compliance e manifesto SHA-256 (100% stdlib Python 3)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OTEL_PATH = ROOT / "observabilidade" / "otel-collector-config.yaml"
ALERT_PATH = ROOT / "observabilidade" / "alert-rules.yml"
REGO_PATH = ROOT / "politicas" / "sbom_policy.rego"
DIST_DIR = ROOT / "dist"


def strip_comments(text: str) -> str:
    """Remove comentarios YAML/Rego (#...) preservando indentacao."""
    lines = []
    for line in text.splitlines():
        cleaned = re.sub(r"(?<!['\"])#.*$", "", line)
        lines.append(cleaned)
    return "\n".join(lines)


def check_otel_scrub(text: str) -> bool:
    """Verifica se transform/scrub_pii esta ativo no pipeline de logs."""
    cleaned = strip_comments(text)
    m = re.search(r"(?ms)^\s*logs:\s*\n(.*?)(?=^\s{2,4}[a-zA-Z0-9_-]+:\s*$|\Z)", cleaned)
    if not m:
        return False
    logs_block = m.group(1)
    return bool(re.search(r"processors:\s*(?:\[[^\]]*transform/scrub_pii[^\]]*\]|(?:\n\s*-\s+[^\n]*)*\n\s*-\s+transform/scrub_pii\b)", logs_block))


def check_alert_rules(text: str) -> bool:
    """Verifica se o alerta esta calibrado com > 0 e for: 0m."""
    cleaned = strip_comments(text)
    has_threshold = bool(re.search(r"increase\s*\(\s*cicd_gate_bypass_total\[5m\]\s*\)\s*>\s*0\b", cleaned))
    has_for_zero = bool(re.search(r"^\s*for:\s*0m\s*$", cleaned, re.MULTILINE))
    return has_threshold and has_for_zero


def check_rego_sbom(text: str) -> bool:
    """Verifica se require_sbom := true esta ativo em sbom_policy.rego."""
    cleaned = strip_comments(text)
    return bool(re.search(r"^\s*require_sbom\s*:=\s*true\b", cleaned, re.MULTILINE))


def probe_stack() -> tuple[str, dict]:
    """Consulta a stack local se estiver ativa; caso contrario opera em modo offline."""
    snapshot: dict = {"esteira_app": "inacessivel", "prometheus_alerts": []}
    try:
        with urllib.request.urlopen("http://localhost:8080/health", timeout=2.0) as resp:
            snapshot["esteira_app"] = json.loads(resp.read().decode("utf-8"))
        with urllib.request.urlopen("http://localhost:9090/api/v1/alerts", timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            snapshot["prometheus_alerts"] = [
                {
                    "alertname": a.get("labels", {}).get("alertname"),
                    "state": a.get("state"),
                }
                for a in data.get("data", {}).get("alerts", [])
            ]
        return "stack_local_docker", snapshot
    except Exception:
        return "offline_estatico", snapshot


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    otel_text = OTEL_PATH.read_text(encoding="utf-8") if OTEL_PATH.is_file() else ""
    alert_text = ALERT_PATH.read_text(encoding="utf-8") if ALERT_PATH.is_file() else ""
    rego_text = REGO_PATH.read_text(encoding="utf-8") if REGO_PATH.is_file() else ""

    r1_ok = check_otel_scrub(otel_text)
    r2_ok = check_alert_rules(alert_text)
    r3_ok = check_rego_sbom(rego_text)
    modo_coleta, snapshot = probe_stack()

    dossier = {
        "projeto": "Missao Chapeu Preto vs. Chapeu Azul",
        "gerado_em_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modo_coleta": modo_coleta,
        "snapshot_stack": snapshot,
        "controles_verificados": {
            "rodada_1_scrub_pii": {
                "arquivo": "observabilidade/otel-collector-config.yaml",
                "ativo": r1_ok,
                "normas": ["LGPD", "PCI-DSS Req. 10"],
            },
            "rodada_2_alerta_bypass": {
                "arquivo": "observabilidade/alert-rules.yml",
                "ativo": r2_ok,
                "normas": ["CMN 4.893/2021", "ISO/IEC 27001"],
            },
            "rodada_3_politica_sbom": {
                "arquivo": "politicas/sbom_policy.rego",
                "ativo": r3_ok,
                "normas": ["Supply Chain Security", "CMN 4.893/2021", "ISO/IEC 27001"],
            },
        },
        "mapeamento_regulatorio": [
            {
                "controle": "Sanitizacao PII e token no Collector preservando canal audit",
                "normas": ["LGPD", "PCI-DSS Req. 10"],
                "status": "CONFORME" if r1_ok else "PENDENTE",
            },
            {
                "controle": "Deteccao de bypass de SAST e alerta imediato (for: 0m)",
                "normas": ["CMN 4.893/2021", "ISO/IEC 27001"],
                "status": "CONFORME" if r2_ok else "PENDENTE",
            },
            {
                "controle": "Bloqueio automatico de artefato sem SBOM em Rego v1",
                "normas": ["CMN 4.893/2021", "ISO/IEC 27001"],
                "status": "CONFORME" if r3_ok else "PENDENTE",
            },
        ],
    }

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    dossier_path = DIST_DIR / "dossie_compliance.json"
    manifest_path = DIST_DIR / "MANIFEST.sha256"

    dossier_path.write_text(json.dumps(dossier, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

    targets = [
        dossier_path,
        OTEL_PATH,
        ALERT_PATH,
        REGO_PATH,
    ]
    manifest_lines = []
    for item in targets:
        if item.is_file():
            rel_posix = item.relative_to(ROOT).as_posix()
            manifest_lines.append(f"{sha256_file(item)}  {rel_posix}")

    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8", newline="\n")

    print(f"OK [gerar_dossie]: modo={modo_coleta} | R1={r1_ok} R2={r2_ok} R3={r3_ok}")
    print(f"  - Dossie gerado: {dossier_path.relative_to(ROOT).as_posix()}")
    print(f"  - Manifesto SHA-256: {manifest_path.relative_to(ROOT).as_posix()} ({len(manifest_lines)} arquivos)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())