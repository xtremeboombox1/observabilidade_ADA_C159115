
# Relatório de Entrega — Missão Chapéu Preto vs. Chapéu Azul

## Identificação

- **Nome completo:** Higor Henrique dos Santos Amorim
- **Trilha escolhida (marque com `x`):** `[ x ]` Trilha 1 (Offline)  |  `[ ]` Trilha 2 (Docker Local)  |  `[ ]` Trilha 3 (Docker + CI)
- **Link da execução verde no GitHub Actions** *(preencher apenas na Trilha 3; nas Trilhas 1 e 2, mantenha `N/A`)*: N/A

---

## 1. Rodada 1 — O Vazamento Silencioso (Logs & Privacidade)

1. **O que você observou no Loki ao executar o Ataque 1 antes da correção?**
   Houve a geração de dois logs, um da aplicação com exposição de dado sensível (CPF e API_TOKEN) além destes o timestamp, level, channel, trace_id e event. E outro log de auditoria com dados de timestamp, level, channel, trace_id, actor (QUEM FEZ A OPERAÇÃO), action e outcome
2. **Qual alteração foi aplicada em `observability/otel-collector-config.yaml`?**
   <<PREENCHA_AQUI>>
3. **Após a correção, o `trace_id` e o canal de auditoria (`channel="audit"`) permaneceram preservados?**
   <<PREENCHA_AQUI>>
4. **Qual risco regulatório (LGPD / PCI-DSS Req. 10) essa correção evitou?**
   <<PREENCHA_AQUI>>

---

## 2. Rodada 2 — O Pulo do Portão (Tracing Distribuído & Alerta Imediato)

1. **Consulta TraceQL com prova negativa usada no Tempo para isolar o deploy sem SAST:**

   ```traceql
   <<PREENCHA_AQUI>>
   ```
2. **`trace_id` infrator localizado na execução do Ataque 2:**
   <<PREENCHA_AQUI>>
3. **Quais valores foram corrigidos em `observability/alert-rules.yml` e por que alertas de compliance usam `for: 0m`?**
   <<PREENCHA_AQUI>>

---

## 3. Rodada 3 — O Artefato Sem Etiqueta de Origem (Supply Chain & SBOM)

1. **Qual alteração foi aplicada em `politicas/sbom_policy.rego` e qual mensagem apareceu ao repetir o Ataque 3?**
   <<PREENCHA_AQUI>>
2. **Por que exigir um SBOM ("tabela nutricional" do software) antes do deploy reduz riscos na cadeia de suprimentos?**
   <<PREENCHA_AQUI>>

---

## 4. Tabela de Mapeamento Regulatório e Dossiê

| Controle Técnico Implementado                                               | Norma / Regulação Associada             | Evidência Gerada na Sua Entrega |
| :--------------------------------------------------------------------------- | :---------------------------------------- | :------------------------------- |
| Mascaramento de CPF e chave de API no Collector                              | LGPD e PCI-DSS Req. 10                    | <<PREENCHA_AQUI>>                |
| Detecção de pulo de etapa (`!~`) e alerta imediato (`for: 0m`)         | Resolução CMN 4.893 e ISO/IEC 27001     | <<PREENCHA_AQUI>>                |
| Bloqueio automático de artefato sem SBOM em Rego v1                         | Supply Chain / CMN 4.893 / ISO/IEC 27001  | <<PREENCHA_AQUI>>                |
| Consolidação em `dist/dossie_compliance.json` + `dist/MANIFEST.sha256` | Cadeia de Custódia e Auditoria Contínua | <<PREENCHA_AQUI>>                |

---

## 5. Checklist Final Antes de Enviar o `.zip`

- `[ ]` `observability/otel-collector-config.yaml` corrigido
- `[ ]` `observability/alert-rules.yml` corrigido
- `[ ]` `politicas/sbom_policy.rego` corrigido
- `[ ]` `dist/dossie_compliance.json` e `dist/MANIFEST.sha256` gerados por `python politicas/gerar_dossie.py`
- `[ ]` `python selfcheck.py --trilha <1|2|3>` executado com sucesso e `resumo_entrega.txt` incluído
