package cicd.supplychain

import rego.v1

# RODADA 3 (Chapéu Azul): altere para true para exigir SBOM obrigatório antes do deploy.
require_sbom := true

deny contains msg if {
	require_sbom
	not input.sbom.present
	msg := "BLOQUEIO DE COMPLIANCE: Artefato rejeitado por ausência de SBOM válido."
}