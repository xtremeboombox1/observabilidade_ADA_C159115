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
   Foi adicionado o processador transform/scrub_pii ao pipeline de logs
3. **Após a correção, o `trace_id` e o canal de auditoria (`channel="audit"`) permaneceram preservados?**
   Com a implemantação o trace_id e o canal de auditoria permaneceram intactos, mas foram mascaradorados os campos sensíveis CPF e API_TOKEN

   ![1797091467023](image/README/1797091467023.png)![1797091437495](image/README/1797091437495.png)
4. **Qual risco regulatório (LGPD / PCI-DSS Req. 10) essa correção evitou?**
   A ocultação do CPF e da API_TOKEN, ajuda a não expor dados sensíveis que ferem a LGPD ou que seja um ponto de vulnerabilidade para ataques hackers

---

## 2. Rodada 2 — O Pulo do Portão (Tracing Distribuído & Alerta Imediato)

1. **Consulta TraceQL com prova negativa usada no Tempo para isolar o deploy sem SAST:**

   ```traceql
   539c6e1fda4f5aec817de38ce9e6e145
   ```
2. **`trace_id` infrator localizado na execução do Ataque 2:
3. **Esse é o mesmo ID do JSON da "Última Execução" e do log `channel="audit"` no Loki (`actor=hotfix-bot`, `action=deploy_without_sast`, `outcome=bypassed`), o que confirma a correlação entre os dois

   ![1797092801407](image/README/1797092801407.png)
4. **Quais valores foram corrigidos em `observability/alert-rules.yml` e por que alertas de compliance usam `for: 0m`?**
   Em alert-rules.yaml, o alerta ComplianceGateBypassed teve o limiar alterado de >50 para >0, o tempo de espera de 60m para 0m. Na configuração original, só dispararia após dezenas de bypasses; com `> 0`, qualquer deploy sem SAST já conta. O `for: 0m` faz o alerta ir direto a `FIRING`, sem 60 minutos de espera. Alertas de compliance usam `for: 0m` porque pular uma etapa obrigatória de segurança é uma violação que não depende de persistência: esperar daria uma janela para o deploy irregular passar sem resposta, o que contraria a Resolução CMN 4.893 e a ISO/IEC 27001, que exigem detecção e resposta tempestivas a incidentes.

---

## 3. Rodada 3 — O Artefato Sem Etiqueta de Origem (Supply Chain & SBOM)

1. **Qual alteração foi aplicada em `politicas/sbom_policy.rego` e qual mensagem apareceu ao repetir o Ataque 3?**
   Ataque 3 sem politíca rego

	![1797181555583](image/README/1797181555583.png)

![1797181606544](image/README/1797181606544.png)

Após atualização script sbom_policy.rego

![1797181914674](image/README/1797181914674.png)

![1797181968042](image/README/1797181968042.png)

Alterando para require_sbom := true o script, fica explícito o bloqueio do deploy

1. **Por que exigir um SBOM ("tabela nutricional" do software) antes do deploy reduz riscos na cadeia de suprimentos?**
   O SBOM lista todos os componentes e dependências do artefato, com versões e origem. Esse inventário pode ser usado para identificar depências com vulnerailidades detectadas para tomar providências quanto ao seu saneamento

---

## 4. Tabela de Mapeamento Regulatório e Dossiê

| Controle Técnico Implementado                                               | Norma / Regulação Associada             | Evidência Gerada na Sua Entrega                                                                                                                                         |
| :--------------------------------------------------------------------------- | :---------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Mascaramento de CPF e chave de API no Collector                              | LGPD e PCI-DSS Req. 10                    | observabilidade/otel-collector-config.yaml com transform/scrub_pii no pipeline de logs; logs do Loki com "***" em channel="app" e trace_id e channel="audit" preservados |
| Detecção de pulo de etapa (`!~`) e alerta imediato (`for: 0m`)         | Resolução CMN 4.893 e ISO/IEC 27001     | observabilidade/alert-rules.yml com >0 e for:0m ; consulta TraceQL com  !~;  trace_id 539c6e1fda4f5aec817de38ce9e6e145; alerta FIRING no Prometheus                   |
| Bloqueio automático de artefato sem SBOM em Rego v1                         | Supply Chain / CMN 4.893 / ISO/IEC 27001  | politicas/sbom_policy.rego com require_sbom := true; mensagem "BLOQUEIO DE COMPLIANCE: Artefato rejeitado por ausência de SBOM válido" no simulador                    |
| Consolidação em `dist/dossie_compliance.json` + `dist/MANIFEST.sha256` | Cadeia de Custódia e Auditoria Contínua | <<PREENCHA_AQUI>>                                                                                                                                                        |

---

## 5. Checklist Final Antes de Enviar o `.zip`

- `[ x ]` `observability/otel-collector-config.yaml` corrigido
- `[ x ]` `observability/alert-rules.yml` corrigido
- `[ x ]` `politicas/sbom_policy.rego` corrigido
- `[ ]` `dist/dossie_compliance.json` e `dist/MANIFEST.sha256` gerados por `python politicas/gerar_dossie.py`
- `[ ]` `python selfcheck.py --trilha <1|2|3>` executado com sucesso e `resumo_entrega.txt` incluído
