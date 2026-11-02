# Failles du projet — état initial et module de démonstration

## 1. Failles réelles présentes dans le projet d'origine (as-is)

| ID | Faille | Fichier | Outil de détection |
|----|--------|---------|--------------------|
| S1 | Token SonarQube en clair | `Jenkinsfile` | Gitleaks |
| S2 | Mot de passe MySQL `password123` en clair | `k8s/deploy-sql.yaml` | Revue manuelle / Checkov |
| S3 | Secret Kubernetes commité (base64 + commentaire en clair) | `k8s/secret-spring.yaml` | Gitleaks / revue manuelle |
| S4 | Utilisateur `root` avec mot de passe vide | `application.properties` | Revue manuelle |
| P1–P8 | Pipeline sans contrôle de sécurité, sans quality gate, tests ignorés, push avant scan, `latest`, erreurs masquées | `Jenkinsfile` | Analyse de l'existant |
| C1–C5 | Conteneur root, image JDK complète, ports incohérents | `Dockerfile` | Trivy, Hadolint, Checkov |
| K1–K7 | Pas de securityContext, de limites, de probes, de NetworkPolicy ; hostPath | `k8s/` | Checkov |
| A1–A9 | API sans authentification, mass assignment, pas de validation, erreurs 500, Swagger exposé | `controllers/`, `services/` | SonarQube, ZAP |

## 2. Module de démonstration volontairement vulnérable (`demo/`)

Ajouté **volontairement** pour démontrer que chaque contrôle du pipeline détecte
et bloque sa catégorie de faille (démarche pédagogique, identifiants factices).

| ID | Faille | OWASP Top 10:2025 | CWE | Fichier | Détection attendue | Correction |
|----|--------|-------------------|-----|---------|--------------------|------------|
| F1 | Injection SQL | A05 Injection | 89 | `SqlInjectionController` | SonarQube (hotspot), Semgrep | Requête paramétrée |
| F2 | XSS réfléchi | A05 Injection | 79 | `XssController` | Semgrep, ZAP | Encodage de sortie |
| F3 | Path traversal | A01 Broken Access Control | 22 | `PathTraversalController` | Semgrep | Normalisation + contrôle du dossier |
| F4 | Désérialisation non sécurisée | A08 Software/Data Integrity | 502 | `DeserializationController` | Semgrep | JSON + DTO / ObjectInputFilter |
| F5 | Hachage MD5 des mots de passe | A04 Cryptographic Failures | 327 / 916 | `PasswordHasher` | SonarQube (hotspot), Semgrep | BCrypt |
| F6 | Secrets codés en dur (faux) | A07 Authentication Failures | 798 | `CloudStorageConfig` | pre-commit + Gitleaks, SonarQube | Variables d'environnement + Jenkins Credentials |
| F7 | IDOR (accès à la note d'un autre) | A01 Broken Access Control | 639 | `IdorController` | Test JUnit `IdorSecurityTest` | Vérification du propriétaire → 403 |
| F8 | Dépendances vulnérables (commons-text 1.9, commons-collections 3.2.1) | A03 Software Supply Chain Failures | 1104 | `pom.xml` | Trivy, OWASP Dependency-Check | Montée de version / suppression |

Note : l'injection **NoSQL** citée dans la consigne n'est pas applicable, le projet
utilisant MySQL (base relationnelle) et non une base NoSQL.

## 3. Versions git

- `v0-as-is` : projet d'origine
- `v1-vulnerable` : projet + module de démonstration (pipeline attendu : rouge)
- `v2-secured` : failles corrigées (pipeline attendu : vert)
