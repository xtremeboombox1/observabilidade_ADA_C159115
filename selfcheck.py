"""Validador pre-entrega automatico (100% stdlib Python 3, suporte nativo a .docx)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def strip_comments(text: str) -> str:
    """Remove comentarios YAML/Rego (#...) preservando estrutura."""
    return "\n".join(re.sub(r"(?<!['\"])#.*$", "", line) for line in text.splitlines())


def read_docx_text(path: Path) -> str:
    """Extrai texto de arquivo .docx usando apenas zipfile e xml.etree.ElementTree."""
    with zipfile.ZipFile(path, "r") as zf:
        xml_bytes = zf.read("word/document.xml")
    root = ET.fromstring(xml_bytes)
    return "\n".join(el.text for el in root.iter() if el.tag.endswith("}t") and el.text)


def ler_relatorio(raiz: Path) -> tuple[Path | None, str]:
    """Localiza e le docs/TEMPLATE_RELATORIO.md/.docx (com fallback na raiz)."""
    for rel in (
        Path("docs") / "TEMPLATE_RELATORIO.md",
        Path("docs") / "TEMPLATE_RELATORIO.docx",
        Path("TEMPLATE_RELATORIO.md"),
        Path("TEMPLATE_RELATORIO.docx"),
    ):
        cand = raiz / rel
        if cand.is_file():
            if cand.suffix == ".md":
                return cand, cand.read_text(encoding="utf-8")
            return cand, read_docx_text(cand)
    return None, ""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_otel(raiz: Path) -> tuple[bool, str]:
    path = raiz / "observabilidade" / "otel-collector-config.yaml"
    if not path.is_file():
        return False, "Arquivo observabilidade/otel-collector-config.yaml nao encontrado."
    cleaned = strip_comments(path.read_text(encoding="utf-8"))
    m = re.search(r"(?ms)^\s*logs:\s*\n(.*?)(?=^\s{2,4}[a-zA-Z0-9_-]+:\s*$|\Z)", cleaned)
    if not m:
        return False, "Pipeline logs nao encontrado em otel-collector-config.yaml."
    ok = bool(
        re.search(
            r"processors:\s*(?:\[[^\]]*transform/scrub_pii[^\]]*\]|(?:\n\s*-\s+[^\n]*)*\n\s*-\s+transform/scrub_pii\b)",
            m.group(1),
        )
    )
    return ok, (
        "transform/scrub_pii ativo em service.pipelines.logs"
        if ok
        else "Inclua transform/scrub_pii na lista processors do pipeline logs."
    )


def check_alerts(raiz: Path) -> tuple[bool, str]:
    path = raiz / "observabilidade" / "alert-rules.yml"
    if not path.is_file():
        return False, "Arquivo observabilidade/alert-rules.yml nao encontrado."
    cleaned = strip_comments(path.read_text(encoding="utf-8"))
    has_gt_zero = bool(re.search(r"increase\s*\(\s*cicd_gate_bypass_total\[5m\]\s*\)\s*>\s*0\b", cleaned))
    has_for_zero = bool(re.search(r"^\s*for:\s*0m\s*$", cleaned, re.MULTILINE))
    ok = has_gt_zero and has_for_zero
    return ok, (
        "Alerta calibrado com > 0 e for: 0m"
        if ok
        else "Ajuste alert-rules.yml para > 0 e for: 0m."
    )


def check_rego(raiz: Path) -> tuple[bool, str]:
    path = raiz / "politicas" / "sbom_policy.rego"
    if not path.is_file():
        return False, "Arquivo politicas/sbom_policy.rego nao encontrado."
    cleaned = strip_comments(path.read_text(encoding="utf-8"))
    ok = bool(re.search(r"^\s*require_sbom\s*:=\s*true\b", cleaned, re.MULTILINE))
    return ok, (
        "require_sbom := true ativo em sbom_policy.rego"
        if ok
        else "Altere require_sbom := false para true em politicas/sbom_policy.rego."
    )


def check_manifest(raiz: Path) -> tuple[bool, str]:
    dossier = raiz / "dist" / "dossie_compliance.json"
    manifest = raiz / "dist" / "MANIFEST.sha256"
    if not dossier.is_file() or not manifest.is_file():
        return False, "Execute 'python politicas/gerar_dossie.py' para gerar dist/dossie_compliance.json e dist/MANIFEST.sha256."
    lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(lines) < 4:
        return False, "MANIFEST.sha256 incompleto (menos de 4 entradas)."
    for ln in lines:
        parts = ln.split(None, 1)
        if len(parts) != 2:
            return False, f"Linha invalida no MANIFEST.sha256: {ln}"
        expected_hash, rel_path = parts
        target = raiz / rel_path
        if not target.is_file():
            return False, f"Arquivo ausente listado no manifesto: {rel_path}"
        actual_hash = sha256_file(target)
        if actual_hash != expected_hash:
            return False, f"Hash divergente para {rel_path}. Execute 'python politicas/gerar_dossie.py' novamente."
    return True, f"Dossie e MANIFEST.sha256 integros ({len(lines)} arquivos verificados)"


def check_workflow_t3(raiz: Path) -> tuple[bool, str]:
    wf = raiz / ".github" / "workflows" / "observabilidade_gate.yml"
    if not wf.is_file():
        return False, "Workflow .github/workflows/observabilidade_gate.yml nao encontrado."
    raw = wf.read_text(encoding="utf-8")
    if "TODO" in raw:
        return False, "Remova o comentario TODO e descomente o step de validacao no workflow da Trilha 3."
    active_lines = strip_comments(raw)
    has_policy = ("opa eval" in active_lines) or ("conftest" in active_lines)
    has_selfcheck = "selfcheck.py" in active_lines
    ok = has_policy and has_selfcheck
    return ok, (
        "Workflow CI ativo com validacao Rego e selfcheck"
        if ok
        else "Ative os comandos opa eval e selfcheck.py no workflow."
    )


def run_checks(raiz: Path, trilha: int) -> tuple[bool, list[tuple[str, bool, str]]]:
    results: list[tuple[str, bool, str]] = []

    rel_path, rel_text = ler_relatorio(raiz)
    if rel_path is None:
        results.append(("Relatorio presente", False, "docs/TEMPLATE_RELATORIO.md ou .docx nao encontrado."))
        results.append(("Sem placeholders pendentes", False, "Relatorio ausente."))
        results.append(("TraceQL com prova negativa", False, "Relatorio ausente."))
    else:
        rel_ok = len(rel_text.strip()) >= 200
        results.append(("Relatorio presente", rel_ok, f"Encontrado: {rel_path.name}"))

        placeholders = [p for p in ("<<PREENCHA_AQUI>>", "TODO", "PREENCHER_AQUI", "[...]") if p in rel_text]
        results.append(
            (
                "Sem placeholders pendentes",
                len(placeholders) == 0,
                "Nenhum marcador pendente" if not placeholders else f"Preencha todos os campos (restou: {', '.join(placeholders)})",
            )
        )

        has_neg = any(op in rel_text for op in ("!~", "!>>", "!<<"))
        has_span = ("pipeline.run" in rel_text) or ("deploy.production" in rel_text)
        tql_ok = has_neg and has_span
        results.append(
            (
                "TraceQL com prova negativa",
                tql_ok,
                "Consulta TraceQL registrada no relatorio" if tql_ok else "Inclua a consulta TraceQL com !~ (ou !>>) e deploy.production/pipeline.run no relatorio.",
            )
        )

    r1_ok, r1_msg = check_otel(raiz)
    results.append(("Rodada 1 (otel-collector-config.yaml)", r1_ok, r1_msg))

    r2_ok, r2_msg = check_alerts(raiz)
    results.append(("Rodada 2 (alert-rules.yml)", r2_ok, r2_msg))

    r3_ok, r3_msg = check_rego(raiz)
    results.append(("Rodada 3 (sbom_policy.rego)", r3_ok, r3_msg))

    man_ok, man_msg = check_manifest(raiz)
    results.append(("Dossie e MANIFEST.sha256", man_ok, man_msg))

    if trilha == 3:
        ci_ok, ci_msg = check_workflow_t3(raiz)
        results.append(("Workflow CI (Trilha 3)", ci_ok, ci_msg))

    all_ok = all(item[1] for item in results)
    return all_ok, results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validador pre-entrega do Projeto Final de Observabilidade")
    parser.add_argument("--trilha", type=int, choices=[1, 2, 3], required=True, help="Trilha escolhida (1, 2 ou 3)")
    args = parser.parse_args(argv)

    all_ok, results = run_checks(ROOT, args.trilha)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = [
        f"=== RESUMO DE ENTREGA — TRILHA {args.trilha} ===",
        f"Data (UTC): {now_utc}",
        f"Status Geral: {'APROVADO PARA ENVIO' if all_ok else 'PENDENCIAS ENCONTRADAS'}",
        "",
    ]
    for label, ok, detail in results:
        tag = "OK" if ok else "PENDENTE"
        lines.append(f"[{tag}] {label}: {detail}")

    summary_text = "\n".join(lines) + "\n"
    (ROOT / "resumo_entrega.txt").write_text(summary_text, encoding="utf-8", newline="\n")
    print(summary_text)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))