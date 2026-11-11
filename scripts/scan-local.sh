#!/usr/bin/env bash
# =============================================================================
# scan-local.sh - Execution ciblee des controles de securite AVANT le push
# Memes outils, memes regles et memes seuils que le pipeline Jenkins.
#
# Usage :
#   ./scripts/scan-local.sh            tous les controles
#   ./scripts/scan-local.sh <cible>    un seul controle : secrets | sast | tests | deps | iac
#
# Code de sortie : 0 si aucun controle bloquant n'echoue, 1 sinon.
# (SonarQube n'est pas inclus : il necessite le serveur ; en local, l'extension
#  SonarQube for IDE applique les memes regles en temps reel.)
# =============================================================================
set -u
cd "$(dirname "$0")/.."

TRIVY_CACHE="${TRIVY_CACHE:-/var/cache/trivy}"
CIBLE="${1:-all}"
ECHECS=0
RESULTATS=()

case "$CIBLE" in
  all|secrets|sast|tests|deps|iac) ;;
  *) echo "Cible inconnue : $CIBLE (secrets | sast | tests | deps | iac)"; exit 2 ;;
esac

# lancer <nom> <bloquant|avertissement> <commande...>
lancer() {
  local nom="$1" type="$2"; shift 2
  echo; echo "===== $nom ($type) ====="
  if "$@"; then
    RESULTATS+=("OK       $nom")
  elif [ "$type" = "bloquant" ]; then
    RESULTATS+=("ECHEC    $nom")
    ECHECS=$((ECHECS + 1))
  else
    RESULTATS+=("ALERTE   $nom (non bloquant)")
  fi
}

veut() { [ "$CIBLE" = "all" ] || [ "$CIBLE" = "$1" ]; }

veut secrets && lancer "Secrets (Gitleaks)" bloquant \
  gitleaks dir . --config .gitleaks.toml --redact --no-banner
veut sast && lancer "SAST (Semgrep)" bloquant \
  semgrep scan --config p/java --error --metrics=off --quiet src/
veut tests && lancer "Tests de securite (Maven)" bloquant \
  mvn -q -B clean verify
veut deps && lancer "SCA (Trivy, HIGH/CRITICAL)" bloquant \
  trivy fs pom.xml --cache-dir "$TRIVY_CACHE" --skip-java-db-update --scanners vuln \
  --severity HIGH,CRITICAL --exit-code 1 --quiet
veut iac && lancer "IaC Kubernetes (Checkov)" avertissement \
  checkov -d k8s/ --compact --quiet
veut iac && lancer "Dockerfile (Hadolint)" avertissement \
  hadolint Dockerfile

echo; echo "==================== BILAN ===================="
printf '%s\n' "${RESULTATS[@]}"
if [ "$ECHECS" -gt 0 ]; then
  echo ">> $ECHECS controle(s) bloquant(s) en echec : corriger avant de pousser."
  exit 1
fi
echo ">> Aucun controle bloquant en echec : le code peut etre pousse."
