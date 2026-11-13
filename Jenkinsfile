// =====================================================================================
//  PIPELINE DEVSECOPS - Student Management (Spring Boot 3.5 / Java 17 / Kubernetes k3s)
// =====================================================================================
//
//  OBJET
//    Chaque push sur la branche main declenche automatiquement ce pipeline. Il execute
//    tous les controles de securite AVANT de publier et de deployer l'application :
//    une vulnerabilite critique ou haute arrete le pipeline (rien n'est publie).
//
//  PRINCIPE D'INTEGRATION DE CHAQUE OUTIL
//    1. l'outil est installe sur l'agent Jenkins (accessible a l'utilisateur jenkins)
//    2. il est appele dans un stage dedie, par une commande sh
//    3. son CODE DE SORTIE decide : 0 = OK ; autre valeur = faille au-dessus du seuil
//       -> Jenkins arrete le pipeline (controle BLOQUANT).
//       Un controle NON BLOQUANT est entoure de catchError : le stage passe en jaune
//       (UNSTABLE) mais le pipeline continue.
//    4. son rapport (JSON et/ou HTML) est ecrit dans reports/ et archive a chaque build.
//
//  POLITIQUE DE BLOCAGE (justification detaillee : rapport, chapitre 6)
//    Stage               Outil              Seuil de blocage
//    ------------------  -----------------  ---------------------------------------------
//    secrets_scan        Gitleaks           1 secret                        -> BLOQUANT
//    build_test          Maven / JUnit      1 test de securite en echec     -> BLOQUANT
//    sast_sonarqube      SonarQube          quality gate DevSecOps-Gate     -> BLOQUANT
//    sast_semgrep        Semgrep            1 finding                       -> BLOQUANT
//    scan_dependencies   Trivy (pom.xml)    CVE HIGH ou CRITICAL (CVSS>=7)  -> BLOQUANT
//    iac_scan            Checkov, Hadolint  ecart de configuration          -> avertissement
//    docker_scan         Trivy (image)      CVE HIGH/CRITICAL corrigeable   -> BLOQUANT
//    dast                OWASP ZAP          alerte                          -> avertissement
//    Exemptions (faux positifs, risques acceptes) : .trivyignore, .gitleaks.toml,
//    annotations checkov.io/skipN dans k8s/*.yaml - toujours justifiees et datees.
//
//  PREREQUIS POUR REPRODUIRE CE PIPELINE (procedure complete : README.md)
//    Outils sur l'agent : Java 17+, Maven, Docker, kubectl (k3s), Gitleaks 8.24,
//      Semgrep 1.183, Trivy 0.76 (cache partage /var/cache/trivy), Checkov 3.4,
//      Hadolint 2.12. ZAP est execute en conteneur (image figee par empreinte).
//    Plugins Jenkins : Pipeline, Git, GitHub, SonarQube Scanner, HTML Publisher,
//      Email Extension, JUnit, Timestamper.
//    Serveur SonarQube declare dans Jenkins sous le nom : SonarQube
//      (quality gate DevSecOps-Gate defini par defaut dans SonarQube).
//    Credentials Jenkins (IDs exacts) :
//      sonar-token       Secret text            token d'analyse SonarQube
//      dockerhub         Username with password access token Docker Hub (lecture/ecriture)
//      db-password       Secret text            mot de passe MySQL de l'application
//      db-root-password  Secret text            mot de passe root MySQL
//      github            Username with password token GitHub (lecture du depot prive)
//    Aucun secret n'est ecrit dans ce fichier : tous viennent de Jenkins Credentials
//    (stockage chiffre, valeurs masquees dans les logs).
// =====================================================================================
pipeline {
    // Execution sur l'agent Jenkins (la VM), ou tous les outils sont installes
    agent any

    options {
        timestamps()                          // horodatage de chaque ligne de log (tracabilite)
        disableConcurrentBuilds()             // un seul build a la fois : pas de deploiements concurrents
        timeout(time: 60, unit: 'MINUTES')    // un build bloque ne tourne pas indefiniment
        buildDiscarder(logRotator(numToKeepStr: '30'))   // historique : 30 builds et leurs rapports
    }

    // Declenchement AUTOMATIQUE a chaque push, sans intervention manuelle
    // Declenchement EVENEMENTIEL a chaque push : GitHub envoie un webhook signe (HMAC,
    // secret partage verifie par Jenkins) a travers un tunnel HTTPS ngrok qui n'expose
    // que /github-webhook/. Aucun polling : Jenkins n'interroge jamais le depot.
    triggers {
        githubPush()
    }

    environment {
        IMAGE_NAME  = 'nouhasd/student-management'
        IMAGE_TAG   = "${env.BUILD_NUMBER}"   // tag = numero de build : chaque image est tracable
        TRIVY_CACHE = '/var/cache/trivy'      // base de vulnerabilites partagee (evite ~1 Go par build)
        // Image ZAP figee par EMPREINTE (sha256) : impossible a modifier par un tiers,
        // contrairement a un tag mobile comme :stable (protection de la supply chain).
        ZAP_IMAGE   = 'ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af'
        APP_URL     = 'http://localhost:30089/student/students/getAllStudents'
        NOTIFY_TO   = 'nouha.saidane@esprit.tn'   // destinataire des notifications
        ES_URL      = 'http://localhost:9200'      // Elasticsearch : historique et tendance (Kibana)
    }

    stages {

        // ---------------------------------------------------------------------------
        // 0. CHECKOUT - recupere exactement la version du code qui a declenche le build
        // ---------------------------------------------------------------------------
        stage('Checkout') {
            steps {
                checkout scm
                sh 'rm -rf reports && mkdir -p reports'   // dossier vide a chaque build : aucun ancien rapport
            }
        }

        // ---------------------------------------------------------------------------
        // 1. SCAN DE SECRETS (Gitleaks) - BLOQUANT des 1 secret
        //    Premier stage : le plus rapide (~1 s) et le plus urgent, un secret publie
        //    etant exploitable immediatement.
        //    dir .                   : analyse tous les fichiers du depot
        //    --config .gitleaks.toml : regles par defaut + exemption documentee de reports/
        //    --redact                : les secrets trouves sont masques dans le rapport
        // ---------------------------------------------------------------------------
        stage('secrets_scan') {
            steps {
                sh 'gitleaks dir . --config .gitleaks.toml --redact --no-banner --report-format json --report-path reports/gitleaks.json'
            }
        }

        // ---------------------------------------------------------------------------
        // 2. BUILD + TESTS DE SECURITE - BLOQUANT des 1 test en echec
        //    mvn verify compile le code, execute les 11 tests (IDOR, XSS, path traversal,
        //    deserialisation, validation, gestion des erreurs, en-tetes HTTP...) et mesure
        //    la couverture (JaCoCo). Un test en echec = une correction de securite annulee.
        // ---------------------------------------------------------------------------
        stage('build_test') {
            steps {
                sh 'mvn -B clean verify'
            }
            post {
                always {
                    // Resultats publies dans Jenkins (historique "Test Result Trend")
                    junit allowEmptyResults: true, testResults: 'target/surefire-reports/*.xml'
                }
            }
        }

        // ---------------------------------------------------------------------------
        // 3. SAST SonarQube - BLOQUANT via le quality gate "DevSecOps-Gate"
        //    withSonarQubeEnv injecte l'URL du serveur et le token (Jenkins Credentials).
        //    sonar.qualitygate.wait=true : le scanner attend le verdict et echoue si le
        //    quality gate est "Failed". (Pas de webhook SonarQube : il refuse les adresses
        //    privees, protection anti-SSRF.) Resultats centralises et historises dans SonarQube.
        // ---------------------------------------------------------------------------
        stage('sast_sonarqube') {
            steps {
                withSonarQubeEnv('SonarQube') {
                    sh 'mvn -B org.sonarsource.scanner.maven:sonar-maven-plugin:sonar -Dsonar.projectKey=student-management -Dsonar.qualitygate.wait=true -Dsonar.qualitygate.timeout=300'
                }
            }
        }

        // ---------------------------------------------------------------------------
        // 4. SAST Semgrep - BLOQUANT des 1 finding
        //    Complete SonarQube Community (sans analyse de flux) : Semgrep suit la donnee
        //    utilisateur jusqu'a l'operation dangereuse (injection SQL, path traversal...).
        //    --config p/java : regles Java du registre Semgrep
        //    --error         : code de sortie != 0 si un finding est trouve
        //    --metrics=off   : aucune telemetrie envoyee
        // ---------------------------------------------------------------------------
        stage('sast_semgrep') {
            steps {
                sh 'semgrep scan --config p/java --metrics=off --error --json --output reports/semgrep.json src/'
            }
        }

        // ---------------------------------------------------------------------------
        // 5. SCA - dependances du pom.xml (Trivy) - BLOQUANT sur HIGH et CRITICAL
        //    HIGH = CVSS 7.0 a 8.9 ; CRITICAL = CVSS 9.0 a 10.
        //    a) rapport complet en JSON (archive)
        //    b) controle bloquant : --exit-code 1 si une CVE HIGH ou CRITICAL est trouvee
        //    .trivyignore (lu automatiquement) contient les exemptions justifiees ; elles
        //    expirent a la date indiquee (exp:) et l'alerte se reactive alors seule.
        // ---------------------------------------------------------------------------
        stage('scan_dependencies') {
            steps {
                sh 'trivy fs pom.xml --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --scanners vuln --severity HIGH,CRITICAL --format json --output reports/trivy-fs.json'
                sh 'trivy fs pom.xml --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --scanners vuln --severity HIGH,CRITICAL --exit-code 1'
            }
        }

        // ---------------------------------------------------------------------------
        // 6. IaC - NON BLOQUANT (avertissement) : "observer avant de bloquer"
        //    Checkov : manifestes Kubernetes (k8s/). Exemptions annotees dans les fichiers
        //      (checkov.io/skipN) avec leur justification. Sortie console + JSON
        //      (reports/checkov.json).
        //    Hadolint : bonnes pratiques du Dockerfile (reports/hadolint.json).
        //    Pas de pipe "| tee" : le shell sh de Jenkins (dash) ne connait pas PIPESTATUS,
        //    on conserve ainsi le vrai code de sortie de l'outil.
        // ---------------------------------------------------------------------------
        stage('iac_scan') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh 'checkov -d k8s/ --compact --quiet -o cli -o json --output-file-path console,reports/checkov.json'
                }
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh 'hadolint --format json Dockerfile > reports/hadolint.json'
                }
            }
        }

        // ---------------------------------------------------------------------------
        // 7. BUILD de l'image Docker
        //    Dockerfile durci : image JRE minimale, utilisateur non-root 10001, port 8089.
        // ---------------------------------------------------------------------------
        stage('docker_build') {
            steps {
                sh 'docker build --pull -t $IMAGE_NAME:$IMAGE_TAG .'   // --pull : image de base toujours a jour
            }
        }

        // ---------------------------------------------------------------------------
        // 8. SCAN DE L'IMAGE (Trivy) - BLOQUANT sur HIGH et CRITICAL corrigeables
        //    Analyse le systeme de base ET les bibliotheques embarquees dans l'image.
        //    Place AVANT le push : une image vulnerable n'est jamais publiee.
        //    --ignore-unfixed (blocage seulement) : une CVE sans correctif disponible ne
        //    bloque pas (aucune version corrigee n'existe) mais reste visible dans le
        //    rapport complet pour etre surveillee.
        // ---------------------------------------------------------------------------
        stage('docker_scan') {
            steps {
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --severity HIGH,CRITICAL --format json --output reports/trivy-image.json'
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1'
            }
        }

        // ---------------------------------------------------------------------------
        // 9. SBOM (Software Bill of Materials) - format CycloneDX
        //    Inventaire de tous les composants de l'image : permet de savoir en quelques
        //    minutes si l'on est concerne par une nouvelle CVE (Cyber Resilience Act).
        // ---------------------------------------------------------------------------
        stage('sbom') {
            steps {
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --format cyclonedx --output reports/sbom.cdx.json'
            }
        }

        // ---------------------------------------------------------------------------
        // 10. PUSH sur Docker Hub - uniquement si tous les controles precedents sont passes
        //     withCredentials injecte l'identifiant et l'access token Docker Hub (droits
        //     limites, expiration 30 jours) dans des variables masquees.
        //     Apostrophes simples : le secret est developpe par le shell, pas par Groovy,
        //     il n'apparait jamais en clair dans les logs. --password-stdin : le mot de
        //     passe ne passe pas en argument de commande.
        // ---------------------------------------------------------------------------
        stage('push') {
            steps {
                withCredentials([usernamePassword(credentialsId: 'dockerhub',
                                                  usernameVariable: 'DH_USER',
                                                  passwordVariable: 'DH_PASS')]) {
                    sh 'echo "$DH_PASS" | docker login -u "$DH_USER" --password-stdin'
                    sh 'docker push $IMAGE_NAME:$IMAGE_TAG'
                    sh 'docker logout'
                    // Nettoyage : l'image est sur Docker Hub, on libere le disque de l'agent
                    sh 'docker rmi $IMAGE_NAME:$IMAGE_TAG || true'
                }
            }
        }

        // ---------------------------------------------------------------------------
        // 11. DEPLOY sur Kubernetes (k3s, namespace devops)
        //     Le Secret Kubernetes est cree DIRECTEMENT depuis les Jenkins Credentials :
        //     les mots de passe ne sont jamais ecrits dans Git ni dans un fichier.
        //     (--dry-run=client -o yaml | kubectl apply : creation ou mise a jour idempotente)
        //     \$DB_PASS : le "\" empeche Groovy de developper la variable ; seul le shell
        //     la lit, le secret reste masque.
        //     Puis : IMAGE_TAG remplace par le numero de build, application des manifestes
        //     durcis (securityContext, limites, probes, NetworkPolicy) et attente que les
        //     pods soient prets (rollout status).
        // ---------------------------------------------------------------------------
        stage('deploy') {
            steps {
                withCredentials([string(credentialsId: 'db-password', variable: 'DB_PASS'),
                                 string(credentialsId: 'db-root-password', variable: 'DB_ROOT_PASS')]) {
                    sh """
                        kubectl create namespace devops --dry-run=client -o yaml | kubectl apply -f -
                        kubectl -n devops create secret generic spring-app-secret \\
                          --from-literal=database-url='jdbc:mysql://mysql-service.devops.svc.cluster.local:3306/studentdb?createDatabaseIfNotExist=true' \\
                          --from-literal=database-username=student_app \\
                          --from-literal=database-password="\$DB_PASS" \\
                          --from-literal=root-password="\$DB_ROOT_PASS" \\
                          --dry-run=client -o yaml | kubectl apply -f -
                    """
                }
                sh '''
                    sed "s|IMAGE_TAG|$IMAGE_TAG|" k8s/deploy-spring.yaml > deploy-spring.rendered.yaml
                    kubectl apply -f k8s/configmap-spring.yaml -f k8s/pvc-sql.yaml -f k8s/service-sql.yaml \
                                  -f k8s/service-spring.yaml -f k8s/networkpolicy-mysql.yaml -f k8s/deploy-sql.yaml
                    kubectl apply -f deploy-spring.rendered.yaml
                    kubectl -n devops rollout status deployment/mysql-deployment --timeout=600s
                    kubectl -n devops rollout status deployment/student-management-deployment --timeout=600s
                '''
            }
        }

        // ---------------------------------------------------------------------------
        // 12. DAST (OWASP ZAP, mode baseline) - NON BLOQUANT (avertissement)
        //     ZAP interroge l'application EN FONCTIONNEMENT (shift-right) et detecte ce qui
        //     n'existe qu'a l'execution (ex. en-tetes HTTP de securite manquants).
        //     Conteneur ZAP fige par empreinte ($ZAP_IMAGE), reseau "host" pour joindre le
        //     NodePort 30089. Rapports HTML (lisible) et JSON (exploitable) dans reports/.
        //     chmod 777 reports : le conteneur ZAP tourne avec un autre utilisateur et doit
        //     pouvoir ecrire ses rapports dans ce dossier (dossier temporaire du build).
        // ---------------------------------------------------------------------------
        stage('dast') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        chmod 777 reports
                        docker run --rm --network host -v "$WORKSPACE/reports:/zap/wrk:rw" "$ZAP_IMAGE" \
                          zap-baseline.py -t "$APP_URL" -r zap-report.html -J zap-report.json
                    '''
                }
            }
            post {
                always {
                    // Lien "Rapport DAST (ZAP)" dans la page du build
                    publishHTML(target: [reportDir: 'reports', reportFiles: 'zap-report.html',
                                         reportName: 'Rapport DAST (ZAP)', keepAll: true,
                                         alwaysLinkToLastBuild: true, allowMissing: true])
                }
            }
        }
    }

    // =====================================================================================
    //  APRES LE BUILD : historisation et notification
    // =====================================================================================
    post {
        always {
            // Historisation long terme : resume chiffre de chaque build envoye a Elasticsearch,
            // visualise dans Kibana (tendance par outil). Ne bloque jamais le pipeline.
            withEnv(["BUILD_RESULT=${currentBuild.currentResult}"]) {
                sh 'python3 scripts/push-metrics.py'
            }
            // Historisation : tous les rapports de securite sont conserves avec chaque build
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
        }
        success {
            echo 'Pipeline DevSecOps reussi : tous les controles de securite sont passes.'
        }
        failure {
            // Notification uniquement quand c'est utile (evite la fatigue des alertes)
            echo 'Pipeline BLOQUE : un controle de securite a echoue. Voir les rapports archives.'
            emailext(
                to: "${env.NOTIFY_TO}",
                mimeType: 'text/html',
                subject: "BLOQUE - ${env.JOB_NAME} #${env.BUILD_NUMBER} : un controle de securite a echoue",
                body: """<h2 style="color:#c0392b">Pipeline DevSecOps bloque</h2>
                         <p>Le build <b>#${env.BUILD_NUMBER}</b> a ete arrete par un controle de securite.
                         <b>Aucune image n'a ete publiee ni deployee.</b></p>
                         <p>Etape en echec et details : <a href="${env.BUILD_URL}console">log du build</a></p>
                         <p>Rapports de securite : <a href="${env.BUILD_URL}artifact/reports/">rapports archives</a></p>"""
            )
        }
        fixed {
            // Le pipeline repasse au vert apres un echec : l'equipe est prevenue
            emailext(
                to: "${env.NOTIFY_TO}",
                mimeType: 'text/html',
                subject: "REPARE - ${env.JOB_NAME} #${env.BUILD_NUMBER} : tous les controles passent",
                body: """<h2 style="color:#27ae60">Pipeline DevSecOps repare</h2>
                         <p>Le build <b>#${env.BUILD_NUMBER}</b> passe de nouveau tous les controles de securite.</p>
                         <p><a href="${env.BUILD_URL}">Voir le build</a></p>"""
            )
        }
    }
}