#!/usr/bin/env python3
"""
push-metrics.py - Envoie a Elasticsearch le resume des rapports de securite d'un build.

Appele dans le bloc post du Jenkinsfile, a la fin de CHAQUE build (reussi ou bloque).
Lit les rapports JSON de reports/, compte les problemes par outil, et envoie un document
dans l'index Elasticsearch "devsecops-scans". Kibana l'utilise pour tracer la TENDANCE
du niveau de securite au fil des builds (historisation sans limite de duree).

Variables d'environnement : ES_URL, JOB_NAME, BUILD_NUMBER, BUILD_RESULT, GIT_COMMIT.
Un rapport absent (stage non execute) donne la valeur null.
Ce script ne fait JAMAIS echouer le pipeline : en cas d'erreur, il affiche un avertissement.
"""
import datetime
import json
import os
import sys
import urllib.request

REPORTS = "reports"


def charger(nom):
    """Charge un rapport JSON ; None s'il est absent ou illisible."""
    chemin = os.path.join(REPORTS, nom)
    if not os.path.isfile(chemin):
        return None
    if os.path.getsize(chemin) == 0:
        return []          # rapport vide = aucun probleme (cas de Hadolint)
    try:
        with open(chemin, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def nb_elements(donnees):
    return len(donnees) if isinstance(donnees, list) else None


def nb_cve_trivy(donnees):
    if donnees is None:
        return None
    return sum(len(r.get("Vulnerabilities") or []) for r in donnees.get("Results", []))


def resume_checkov(donnees, cle):
    if donnees is None:
        return None
    elements = donnees if isinstance(donnees, list) else [donnees]
    return sum(e.get("summary", {}).get(cle, 0) for e in elements)


def nb_alertes_zap(donnees, niveau):
    if donnees is None:
        return None
    return sum(1 for site in donnees.get("site", [])
               for alerte in site.get("alerts", [])
               if str(alerte.get("riskcode")) == niveau)


semgrep = charger("semgrep.json")
checkov = charger("checkov.json")
zap = charger("zap-report.json")

document = {
    "@timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "job": os.getenv("JOB_NAME", "local"),
    "build": int(os.getenv("BUILD_NUMBER", "0")),
    "result": os.getenv("BUILD_RESULT", "UNKNOWN"),
    "commit": os.getenv("GIT_COMMIT", "")[:8],
    "gitleaks_secrets": nb_elements(charger("gitleaks.json")),
    "semgrep_findings": len(semgrep.get("results", [])) if isinstance(semgrep, dict) else None,
    "trivy_deps_high_critical": nb_cve_trivy(charger("trivy-fs.json")),
    "trivy_image_high_critical": nb_cve_trivy(charger("trivy-image.json")),
    "checkov_failed": resume_checkov(checkov, "failed"),
    "checkov_skipped": resume_checkov(checkov, "skipped"),
    "hadolint_issues": nb_elements(charger("hadolint.json")),
    "zap_high": nb_alertes_zap(zap, "3"),
    "zap_medium": nb_alertes_zap(zap, "2"),
    "zap_low": nb_alertes_zap(zap, "1"),
}

url = os.getenv("ES_URL", "http://localhost:9200") + "/devsecops-scans/_doc"
requete = urllib.request.Request(url, data=json.dumps(document).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
try:
    with urllib.request.urlopen(requete, timeout=10) as reponse:
        print(f"Metriques de securite envoyees a Elasticsearch (HTTP {reponse.status}) :")
        print(json.dumps(document, indent=2))
except Exception as erreur:   # le reporting ne doit jamais bloquer une livraison
    print(f"AVERTISSEMENT : metriques non envoyees a Elasticsearch : {erreur}")
sys.exit(0)
