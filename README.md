# Student Management — Pipeline DevSecOps

Application **Spring Boot** de gestion d'étudiants, livrée par un **pipeline Jenkins DevSecOps** :
chaque `push` déclenche automatiquement les contrôles de sécurité, et une vulnérabilité **haute ou
critique** bloque la livraison avant toute publication ou tout déploiement.

> Projet ESPRIT — Classe 5NIDS5 — Module *Labs : Cybersecurity and Coding*
> Réalisé par **Nouha Saidane** et **Soulayma Boukhadhra** — Encadrant : **M. Taoufik Bessrour**

---

## Sommaire

1. [Vue d'ensemble](#1-vue-densemble)
2. [Contrôles de sécurité](#2-contrôles-de-sécurité)
3. [Politique de blocage](#3-politique-de-blocage)
4. [Prérequis](#4-prérequis)
5. [Installation de l'environnement](#5-installation-de-lenvironnement)
6. [Configuration de SonarQube](#6-configuration-de-sonarqube)
7. [Configuration de Jenkins](#7-configuration-de-jenkins)
8. [Déclenchement automatique (webhook)](#8-déclenchement-automatique-webhook)
9. [Poste du développeur](#9-poste-du-développeur)
10. [Vérifier l'installation](#10-vérifier-linstallation)
11. [Exploitation au quotidien](#11-exploitation-au-quotidien)
12. [Structure du dépôt](#12-structure-du-dépôt)

---

## 1. Vue d'ensemble

| Élément | Valeur |
|---|---|
| Application | Java 17, Spring Boot 3.5.16, Spring Data JPA, MySQL 8.0.40 |
| Conteneur | Image JRE minimale, utilisateur non-root `10001`, port `8089` |
| Orchestration | Kubernetes (k3s), namespace `devops`, NodePort `30089`, contexte `/student` |
| CI/CD | Jenkins, pipeline déclaratif de 13 stages (`Jenkinsfile`) |
| Registre | Docker Hub : `nouhasd/student-management:<n° de build>` |

```
IDE (VS Code)  →  pre-commit  →  git push  →  Jenkins (13 stages)  →  Docker Hub  →  Kubernetes  →  DAST
 extensions       Gitleaks        webhook      secrets, tests, SAST,     image          déploiement     OWASP ZAP
 de sécurité      Semgrep         GitHub       SCA, IaC, image, SBOM     scannée        durci
```

---

## 2. Contrôles de sécurité

| Couche | Outil | Ce qui est contrôlé |
|---|---|---|
| IDE | SonarQube for IDE (mode connecté), Semgrep, Aqua Trivy, hadolint | Failles du code, secrets, dépendances, Dockerfile — en temps réel |
| Commit | pre-commit : Gitleaks, Semgrep, detect-private-key, large files | Secrets et failles de code évidentes |
| Avant push | `scripts/scan-local.sh` | Mêmes contrôles et mêmes seuils que le pipeline |
| `secrets_scan` | Gitleaks | Secrets dans le dépôt |
| `build_test` | Maven, JUnit, JaCoCo | Tests de sécurité (IDOR, XSS, désérialisation, validation, erreurs, en-têtes) |
| `sast_sonarqube` | SonarQube + quality gate `DevSecOps-Gate` | Vulnérabilités, fiabilité, couverture, hotspots |
| `sast_semgrep` | Semgrep (`p/java`) | Injections, path traversal, cryptographie faible (analyse de flux) |
| `scan_dependencies` | Trivy (`pom.xml`) | CVE des dépendances |
| `iac_scan` | Checkov, Hadolint | Manifestes Kubernetes, Dockerfile |
| `docker_scan` | Trivy (image) | CVE du système de base et des bibliothèques de l'image |
| `sbom` | Trivy (CycloneDX) | Inventaire des composants |
| `dast` | OWASP ZAP (baseline, image figée par empreinte) | Application déployée : en-têtes, réponses, divulgations |

---

## 3. Politique de blocage

| Stage | Seuil | Décision |
|---|---|---|
| `secrets_scan` | 1 secret | **Bloquant** |
| `build_test` | 1 test en échec | **Bloquant** |
| `sast_sonarqube` | Quality gate `DevSecOps-Gate` en échec | **Bloquant** |
| `sast_semgrep` | 1 finding | **Bloquant** |
| `scan_dependencies` | 1 CVE HIGH ou CRITICAL (CVSS ≥ 7) | **Bloquant** |
| `docker_scan` | 1 CVE HIGH ou CRITICAL **avec correctif disponible** | **Bloquant** |
| `iac_scan` | Écart de configuration | Avertissement (stage jaune) |
| `dast` | Alerte ZAP | Avertissement (stage jaune) |

**Quality gate `DevSecOps-Gate` :** Security Rating = A (code global) · Reliability Rating ≤ B (code
global) · Security Hotspots Reviewed = 100 % · Coverage ≥ 40 % · Duplicated Lines ≤ 3 % (nouveau code).

### Exemptions (faux positifs ou risques non exploitables)

Une exemption est **ciblée** (une CVE, une règle, une ressource), **justifiée par écrit**, **datée**
et **versionnée**. Elle ne désactive jamais un outil.

| Outil | Fichier | Format |
|---|---|---|
| Trivy | `.trivyignore` | Commentaire de justification + `CVE-XXXX-YYYY exp:AAAA-MM-JJ` (réactivation automatique à expiration) |
| Checkov | `k8s/*.yaml` | Annotation `checkov.io/skipN: CKV_K8S_XX=<justification>` |
| Gitleaks | `.gitleaks.toml` | `allowlist` avec description |

---

## 4. Prérequis

- VM **Ubuntu 22.04**, 4 vCPU, **10 Go de RAM**, **80 Go de disque recommandés**
- Réseau **NAT avec adresse IP fixe** (netplan), accès Internet
- Comptes : GitHub (dépôt), Docker Hub (access token lecture/écriture)

---

## 5. Installation de l'environnement

### 5.1 Outils de l'agent Jenkins

```bash
sudo apt install -y openjdk-17-jdk maven docker.io python3 pipx
# Jenkins : voir https://www.jenkins.io/doc/book/installing/linux/
sudo usermod -aG docker jenkins

# Semgrep et Checkov pour tout le système (accessibles à l'utilisateur jenkins)
sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install semgrep==1.183.0
sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install checkov==3.4.3

# Gitleaks 8.24, Trivy 0.76, Hadolint 2.12 : binaires officiels dans /usr/local/bin

# Cache Trivy partagé (évite de retélécharger ~1 Go de base de vulnérabilités à chaque build)
sudo mkdir -p /var/cache/trivy && sudo chown -R jenkins:jenkins /var/cache/trivy
sudo chmod -R g+rwX /var/cache/trivy
```

### 5.2 Kubernetes (k3s)

```bash
curl -sfL https://get.k3s.io | sh -
sudo mkdir -p /var/lib/jenkins/.kube
sudo cp /etc/rancher/k3s/k3s.yaml /var/lib/jenkins/.kube/config
sudo chown -R jenkins:jenkins /var/lib/jenkins/.kube
```

> Disque de 50 Go seulement : abaisser les seuils d'éviction de k3s dans
> `/etc/rancher/k3s/config.yaml` (`kubelet-arg: ["eviction-hard=imagefs.available<5%,nodefs.available<5%"]`),
> puis `sudo systemctl restart k3s`. À réserver au laboratoire.

### 5.3 Services de support

```bash
# SonarQube
echo "vm.max_map_count=524288" | sudo tee /etc/sysctl.d/99-sonarqube.conf && sudo sysctl --system
docker run -d --name sonarqube --restart unless-stopped -p 9000:9000 sonarqube:community

# Mailpit (serveur SMTP de test, interface web sur :8025)
docker run -d --name mailpit --restart unless-stopped -p 8025:8025 -p 1025:1025 axllent/mailpit

# Elasticsearch (local uniquement) + Kibana : historisation et tendance des résultats
docker network create elk
docker run -d --name elasticsearch --restart unless-stopped --net elk -p 127.0.0.1:9200:9200 \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e ES_JAVA_OPTS="-Xms512m -Xmx512m" docker.elastic.co/elasticsearch/elasticsearch:8.15.3
docker run -d --name kibana --restart unless-stopped --net elk -p 5601:5601 \
  -e ELASTICSEARCH_HOSTS=http://elasticsearch:9200 -e NODE_OPTIONS="--max-old-space-size=512" \
  docker.elastic.co/kibana/kibana:8.15.3
```

> Elasticsearch n'écoute que sur `127.0.0.1` : l'authentification désactivée est un compromis de
> laboratoire. En production : authentification, TLS et stockage dédié.

---

## 6. Configuration de SonarQube

1. Ouvrir `http://<ip-vm>:9000`, changer le mot de passe `admin`.
2. Créer le projet **`student-management`**.
3. **My Account → Security** : générer un **Global Analysis Token** (préfixe `sqa_`) pour Jenkins.
4. **Quality Gates → Create** `DevSecOps-Gate` avec les conditions de la [section 3](#3-politique-de-blocage),
   puis **Set as Default**.

---

## 7. Configuration de Jenkins

1. **Plugins** : Pipeline, Git, GitHub, SonarQube Scanner, HTML Publisher, Email Extension, JUnit,
   Timestamper, Pipeline: Stage View.
2. **Manage Jenkins → System** :
   - serveur SonarQube nommé **`SonarQube`**, URL `http://localhost:9000`, token `sonar-token` ;
   - serveur SMTP `localhost`, port `1025` (Mailpit).
3. **Credentials** (identifiants exacts attendus par le `Jenkinsfile`) :

| ID | Type | Contenu |
|---|---|---|
| `sonar-token` | Secret text | Global Analysis Token SonarQube |
| `dockerhub` | Username with password | Utilisateur + access token Docker Hub (30 jours) |
| `db-password` | Secret text | Mot de passe MySQL de l'application (`student_app`) |
| `db-root-password` | Secret text | Mot de passe root MySQL |
| `github` | Username with password | Token GitHub (lecture du dépôt privé) |

4. **Job** de type *Pipeline* `student-management-devsecops` : *Pipeline script from SCM*, dépôt
   GitHub, credentials `github`, branche `*/main`, script `Jenkinsfile`.
5. Lancer **un premier build manuel** : Jenkins enregistre alors les déclencheurs du `Jenkinsfile`.

---

## 8. Déclenchement automatique (webhook)

La VM n'étant pas joignable depuis Internet, le webhook GitHub est relayé par **smee.io**.

1. Créer un canal sur <https://smee.io>.
2. GitHub → **Settings → Webhooks → Add webhook** : *Payload URL* = URL du canal,
   *Content type* = `application/json`, événement **push**.
3. Installer le client et le déclarer en service :

```bash
sudo npm install -g smee-client
SMEE_BIN=$(which smee)
sudo tee /etc/systemd/system/smee.service > /dev/null << EOF
[Unit]
Description=Relais webhook GitHub vers Jenkins (smee)
After=network-online.target jenkins.service
Wants=network-online.target

[Service]
User=<utilisateur>
ExecStart=$SMEE_BIN -u https://smee.io/<canal> -t http://localhost:8080/github-webhook/
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now smee
```

> smee.io est un relais public, adapté au laboratoire. En production : Jenkins derrière un reverse
> proxy HTTPS et webhook authentifié par secret partagé (signature HMAC).

---

## 9. Poste du développeur

### 9.1 IDE

VS Code (éventuellement connecté à la VM par **Remote - SSH**) avec les extensions officielles :
**SonarQube for IDE** (SonarSource), **Semgrep**, **Aqua Trivy**, **hadolint**, **Extension Pack for Java**.

**Mode connecté de SonarQube for IDE** : la liaison au projet est fournie par
`.sonarlint/connectedMode.json` (sans secret). Il suffit de créer un **User Token** personnel
(préfixe `squ_`) dans SonarQube et de le saisir dans l'extension. Un token d'analyse (`sqa_`) ne
suffit pas : il n'a pas le droit de lire le projet.

### 9.2 Hooks pre-commit

```bash
pipx install pre-commit
pre-commit install            # active les hooks du dépôt
pre-commit run --all-files    # vérification initiale : tous les hooks doivent être "Passed"
```

### 9.3 Contrôles complets avant un push

```bash
./scripts/scan-local.sh            # tous les contrôles
./scripts/scan-local.sh deps       # un seul : secrets | sast | tests | deps | iac
```

> L'utilisateur doit pouvoir écrire dans `/var/cache/trivy` : `sudo usermod -aG jenkins <utilisateur>`,
> puis se reconnecter.

---

## 10. Vérifier l'installation

```bash
git commit --allow-empty -m "test: declenchement automatique" && git push
```

Attendu :

- un build démarre en quelques secondes dans Jenkins (« Started by GitHub push ») ;
- tous les stages sont verts, sauf `iac_scan` et éventuellement `dast` (jaunes, non bloquants) ;
- l'image `nouhasd/student-management:<n° de build>` apparaît sur Docker Hub ;
- `kubectl -n devops get pods` : MySQL et l'application en `1/1 Running` ;
- l'application répond : `http://<ip-vm>:30089/student/students/getAllStudents` ;
- Kibana (`http://<ip-vm>:5601`) → Discover → data view `devsecops-scans*` : une ligne par build.

---

## 11. Exploitation au quotidien

### Quand le pipeline bloque

1. Lire l'email **BLOQUÉ** (Mailpit `:8025`) : il indique le build et donne les liens utiles.
2. Ouvrir le **log du build** pour identifier le stage en échec.
3. Ouvrir le **rapport** correspondant dans les artefacts (`reports/`).
4. Corriger, vérifier en local avec `./scripts/scan-local.sh`, puis pousser.
5. Le pipeline repasse au vert : email **RÉPARÉ**.

### Quand une alerte est un faux positif

Ne jamais désactiver l'outil. Ajouter une **exemption ciblée** ([section 3](#exemptions-faux-positifs-ou-risques-non-exploitables))
avec la raison, le validateur, la date et une date d'expiration, puis la faire relire avant fusion.

### Rapports produits à chaque build

| Contrôle | Rapport (`reports/`) |
|---|---|
| Secrets | `gitleaks.json` |
| SAST Semgrep | `semgrep.json` |
| SCA | `trivy-fs.json` |
| IaC | `checkov.json`, `hadolint.json` |
| Image | `trivy-image.json` |
| SBOM | `sbom.cdx.json` |
| DAST | `zap-report.html`, `zap-report.json` |

Les résultats SAST sont centralisés dans **SonarQube** ; le résumé chiffré de chaque build est
envoyé à **Elasticsearch** (`scripts/push-metrics.py`) et visualisé dans **Kibana**.

> Le lien « Rapport DAST (ZAP) » de Jenkins peut s'afficher vide : la politique CSP de Jenkins
> bloque le JavaScript du rapport. Ouvrir `zap-report.html` depuis les artefacts.

---

## 12. Structure du dépôt

| Chemin | Rôle |
|---|---|
| `Jenkinsfile` | Pipeline DevSecOps (13 stages), documenté |
| `.pre-commit-config.yaml` | Hooks locaux (Gitleaks, Semgrep, clés privées, gros fichiers, conflits) |
| `scripts/scan-local.sh` | Exécution ciblée des contrôles avant le push |
| `scripts/push-metrics.py` | Envoi des métriques de chaque build à Elasticsearch |
| `.sonarlint/connectedMode.json` | Liaison partagée de l'IDE au serveur SonarQube |
| `.gitleaks.toml` | Règles Gitleaks et exemption documentée |
| `.trivyignore` | Exemptions de CVE justifiées et datées |
| `Dockerfile` | Image JRE, correctifs système, utilisateur non-root |
| `k8s/` | Manifestes durcis, NetworkPolicy, exemptions Checkov annotées |
| `src/test/.../security/` | Tests de sécurité |
| `reports/avant/` | Rapports de l'état des lieux initial |
| `docs/FAILLES-DEMO.md` | Documentation du module de démonstration vulnérable |

Le rapport de projet détaille la démarche, les corrections, les seuils et les résultats.