// =====================================================================================
//  PIPELINE DEVSECOPS - Student Management (Spring Boot 3.5 / Java 17 / Kubernetes k3s)
// =====================================================================================
//
//  OBJET
//    Chaque push sur la branche main declenche automatiquement ce pipeline. Il execute
//    tous les controles de securite AVANT de publier et de deployer l'application :
//    une vulnerabilite critique ou haute arrete le pipeline.
//
//  ORDRE DU PIPELINE (chaque etape produit une preuve que la suivante verifie)
//    CI          secrets_scan -> build_test -> sast_sonarqube -> sast_semgrep
//                -> scan_dependencies -> iac_scan
//    BUILD       docker_build -> docker_scan -> sbom -> push (empreinte sha256)
//                -> sign_image (Cosign : signature + SBOM atteste)
//    PREPROD     verify_signature -> deploy_staging (namespace devops-staging, :30090)
//                -> dast_staging (ZAP) -> suppression du staging
//    PRODUCTION  deploy_production (signature reverifiee, MEME empreinte) -> smoke_test
//    "Build once, deploy many" : l'image n'est construite qu'une fois ; c'est la meme
//    empreinte (sha256) qui est signee, testee en staging puis deployee en production.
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
//    iac_scan            Checkov, Hadolint  ecart de configuration          -> BLOQUANT
//                                           (apres une phase d'observation)
//    docker_scan         Trivy (image)      CVE HIGH/CRITICAL corrigeable   -> BLOQUANT
//    sign_image          Cosign             signature impossible            -> BLOQUANT
//    verify_signature    Cosign             signature absente ou invalide   -> BLOQUANT
//    dast_staging        OWASP ZAP          alerte High sur le staging      -> BLOQUANT
//                                           alertes Medium/Low              -> rapport
//    deploy_production   Cosign             signature absente ou invalide   -> BLOQUANT
//    smoke_test          curl               app KO, en-tete absent, admin   -> BLOQUANT
//                                           expose                            + rollback
//    Exemptions (faux positifs, risques acceptes) : .trivyignore, .gitleaks.toml,
//    annotations checkov.io/skipN dans k8s/*.yaml - toujours justifiees et datees.
//
//  PREREQUIS POUR REPRODUIRE CE PIPELINE (procedure complete : README.md)
//    Outils sur l'agent : Java 17+, Maven, Docker, kubectl (k3s), Gitleaks 8.24,
//      Semgrep 1.183, Trivy 0.76 (cache partage /var/cache/trivy), Checkov 3.4,
//      Hadolint 2.12, Cosign 2.4.1 (empreinte SHA-256 verifiee a l'installation).
//      ZAP est execute en conteneur (image figee par empreinte).
//    Plugins Jenkins : Pipeline, Git, GitHub, SonarQube Scanner, HTML Publisher,
//      Email Extension, JUnit, Timestamper, Credentials Binding.
//    Serveur SonarQube declare dans Jenkins sous le nom : SonarQube
//      (quality gate DevSecOps-Gate defini par defaut dans SonarQube).
//    Credentials Jenkins (IDs exacts) :
//      sonar-token       Secret text            token d'analyse SonarQube
//      dockerhub         Username with password access token Docker Hub (lecture/ecriture)
//      db-password       Secret text            mot de passe MySQL de l'application
//      db-root-password  Secret text            mot de passe root MySQL
//      github            Username with password token GitHub (lecture du depot prive)
//      cosign-key        Secret file            cle PRIVEE Cosign (chiffree)
//      cosign-password   Secret text            mot de passe de la cle privee Cosign
//    La cle PUBLIQUE Cosign (cosign.pub) est versionnee dans le depot : elle sert
//    uniquement a verifier les signatures.
//    Aucun secret n'est ecrit dans ce fichier : tous viennent de Jenkins Credentials
//    (stockage chiffre, valeurs masquees dans les logs).
// =====================================================================================


// -------------------------------------------------------------------------------------
//  deployTo(namespace, nodePort) - deploiement IDENTIQUE en staging et en production
//    Les manifestes k8s/ sont ecrits pour la production (namespace devops, port 30089).
//    Pour un autre environnement, une COPIE temporaire est generee (rendered/<ns>/) :
//      namespace devops         -> namespace cible
//      nodePort 30089           -> port cible
//      image :IMAGE_TAG         -> image@sha256:... (EMPREINTE signee, jamais un tag)
//    Le Secret Kubernetes est cree DIRECTEMENT depuis les Jenkins Credentials :
//    les mots de passe ne sont jamais ecrits dans Git ni dans un fichier.
// -------------------------------------------------------------------------------------
def deployTo(String ns, String port) {
    withEnv(["NS=${ns}", "NODE_PORT=${port}"]) {
        withCredentials([string(credentialsId: 'db-password', variable: 'DB_PASS'),
                         string(credentialsId: 'db-root-password', variable: 'DB_ROOT_PASS')]) {
            sh '''
                kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
                kubectl -n "$NS" create secret generic spring-app-secret \
                  --from-literal=database-url="jdbc:mysql://mysql-service.$NS.svc.cluster.local:3306/studentdb?createDatabaseIfNotExist=true" \
                  --from-literal=database-username=student_app \
                  --from-literal=database-password="$DB_PASS" \
                  --from-literal=root-password="$DB_ROOT_PASS" \
                  --dry-run=client -o yaml | kubectl apply -f -
            '''
        }
        sh '''
            OUT="rendered/$NS"
            rm -rf "$OUT" && mkdir -p "$OUT"
            for f in configmap-spring pvc-sql service-sql service-spring networkpolicy-mysql networkpolicy-app deploy-sql deploy-spring; do
                sed -e "s|namespace: devops\\$|namespace: $NS|" \
                    -e "s|nodePort: 30089|nodePort: $NODE_PORT|" \
                    -e "s|nouhasd/student-management:IMAGE_TAG|$IMAGE_REF|" \
                    "k8s/$f.yaml" > "$OUT/$f.yaml"
            done
            echo "Image deployee dans $NS :"
            grep "image:" "$OUT/deploy-spring.yaml"
            kubectl apply -f "$OUT/"
            kubectl -n "$NS" rollout status deployment/mysql-deployment --timeout=600s
            kubectl -n "$NS" rollout status deployment/student-management-deployment --timeout=600s
        '''
    }
}


pipeline {
    // Execution sur l'agent Jenkins (la VM), ou tous les outils sont installes
    agent any

    options {
        timestamps()                          // horodatage de chaque ligne de log (tracabilite)
        disableConcurrentBuilds()             // un seul build a la fois : pas de deploiements concurrents
        timeout(time: 60, unit: 'MINUTES')    // un build bloque ne tourne pas indefiniment
        buildDiscarder(logRotator(numToKeepStr: '30'))   // historique : 30 builds et leurs rapports
    }

    // Declenchement EVENEMENTIEL a chaque push : GitHub envoie un webhook signe (HMAC,
    // secret partage verifie par Jenkins) a travers un tunnel HTTPS ngrok qui n'expose
    // que /github-webhook/. Aucun polling : Jenkins n'interroge jamais le depot.
    triggers {
        githubPush()
    }

    environment {
        IMAGE_NAME   = 'nouhasd/student-management'
        IMAGE_TAG    = "${env.BUILD_NUMBER}"   // tag = numero de build : chaque image est tracable
        TRIVY_CACHE  = '/var/cache/trivy'      // base de vulnerabilites partagee (evite ~1 Go par build)
        // Image ZAP figee par EMPREINTE (sha256) : impossible a modifier par un tiers,
        // contrairement a un tag mobile comme :stable (protection de la supply chain).
        ZAP_IMAGE    = 'ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af'
        // Deux environnements sur le meme cluster k3s, isoles par namespace
        PROD_NS      = 'devops'
        PROD_PORT    = '30089'
        APP_URL      = 'http://localhost:30089/student/students/getAllStudents'
        STAGING_NS   = 'devops-staging'
        STAGING_PORT = '30090'
        STAGING_URL  = 'http://localhost:30090/student/students/getAllStudents'
        NOTIFY_TO    = 'nouha.saidane@esprit.tn'   // destinataire des notifications
        ES_URL       = 'http://localhost:9200'      // Elasticsearch : historique et tendance (Kibana)
    }

    stages {

        // ---------------------------------------------------------------------------
        // 0. CHECKOUT - recupere exactement la version du code qui a declenche le build
        // ---------------------------------------------------------------------------
        stage('Checkout') {
            steps {
                checkout scm
                sh 'rm -rf reports rendered && mkdir -p reports'   // aucun ancien rapport
            }
        }

        // ---------------------------------------------------------------------------
        // 1. SCAN DE SECRETS (Gitleaks) - BLOQUANT des 1 secret
        //    Premier stage : le plus rapide (~1 s) et le plus urgent, un secret publie
        //    etant exploitable immediatement.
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
        //    mvn verify compile le code, execute les tests de securite (IDOR, XSS, path
        //    traversal, deserialisation, validation, erreurs, en-tetes HTTP...) et mesure
        //    la couverture (JaCoCo). Un test en echec = une correction de securite annulee.
        // ---------------------------------------------------------------------------
        stage('build_test') {
            steps {
                sh 'mvn -B clean verify'
            }
            post {
                always {
                    junit allowEmptyResults: true, testResults: 'target/surefire-reports/*.xml'
                }
            }
        }

        // ---------------------------------------------------------------------------
        // 3. SAST SonarQube - BLOQUANT via le quality gate "DevSecOps-Gate"
        //    sonar.qualitygate.wait=true : le scanner attend le verdict et echoue si le
        //    quality gate est "Failed".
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
        //    Complete SonarQube Community : suit la donnee utilisateur jusqu'a l'operation
        //    dangereuse (injection SQL, path traversal...).
        // ---------------------------------------------------------------------------
        stage('sast_semgrep') {
            steps {
                sh 'semgrep scan --config p/java --metrics=off --error --json --output reports/semgrep.json src/'
            }
        }

        // ---------------------------------------------------------------------------
        // 5. SCA - dependances du pom.xml (Trivy) - BLOQUANT sur HIGH et CRITICAL
        //    .trivyignore contient les exemptions justifiees ; elles expirent a la date
        //    indiquee (exp:) et l'alerte se reactive alors seule.
        // ---------------------------------------------------------------------------
        stage('scan_dependencies') {
            steps {
                sh 'trivy fs pom.xml --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --scanners vuln --severity HIGH,CRITICAL --format json --output reports/trivy-fs.json'
                sh 'trivy fs pom.xml --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --scanners vuln --severity HIGH,CRITICAL --exit-code 1'
            }
        }

        // ---------------------------------------------------------------------------
        // 6. IaC - BLOQUANT (Checkov : manifestes Kubernetes ; Hadolint : Dockerfile)
        //    "Durcir progressivement" : le stage a d'abord tourne en mode OBSERVATION
        //    (avertissement). Les ecarts mesures ont ete corriges (image MySQL par
        //    empreinte, NetworkPolicy de l'application, secrets MySQL montes en fichiers)
        //    ou exemptes avec justification et date de revue. Le controle est
        //    desormais BLOQUANT : toute nouvelle mauvaise configuration arrete le pipeline.
        // ---------------------------------------------------------------------------
        stage('iac_scan') {
            steps {
                sh 'checkov -d k8s/ --compact --quiet -o cli -o json --output-file-path console,reports/checkov.json'
                sh 'hadolint --format json Dockerfile > reports/hadolint.json'
            }
        }

        // ---------------------------------------------------------------------------
        // 7. BUILD de l'image Docker (UNE SEULE FOIS pour tous les environnements)
        //    Dockerfile durci : image JRE minimale, utilisateur non-root 10001, port 8089.
        // ---------------------------------------------------------------------------
        stage('docker_build') {
            steps {
                sh 'docker build --pull -t $IMAGE_NAME:$IMAGE_TAG .'
            }
        }

        // ---------------------------------------------------------------------------
        // 8. SCAN DE L'IMAGE (Trivy) - BLOQUANT sur HIGH et CRITICAL corrigeables
        //    Place AVANT le push : une image vulnerable n'est jamais publiee.
        // ---------------------------------------------------------------------------
        stage('docker_scan') {
            steps {
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --severity HIGH,CRITICAL --format json --output reports/trivy-image.json'
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1'
            }
        }

        // ---------------------------------------------------------------------------
        // 9. SBOM (CycloneDX) - inventaire de tous les composants de l'image.
        //    Il sera ATTACHE a l'image signee au stage sign_image.
        // ---------------------------------------------------------------------------
        stage('sbom') {
            steps {
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --format cyclonedx --output reports/sbom.cdx.json'
            }
        }

        // ---------------------------------------------------------------------------
        // 10. PUSH sur Docker Hub + recuperation de l'EMPREINTE (sha256)
        //     Un tag (:12) peut etre deplace vers une autre image ; une empreinte ne peut
        //     pas changer. Toute la suite (signature, staging, production) utilise donc
        //     IMAGE_REF = nouhasd/student-management@sha256:...
        // ---------------------------------------------------------------------------
        stage('push') {
            steps {
                withCredentials([usernamePassword(credentialsId: 'dockerhub',
                                                  usernameVariable: 'DH_USER',
                                                  passwordVariable: 'DH_PASS')]) {
                    sh 'echo "$DH_PASS" | docker login -u "$DH_USER" --password-stdin'
                    sh 'docker push $IMAGE_NAME:$IMAGE_TAG'
                    sh 'docker logout'
                }
                script {
                    env.IMAGE_REF = sh(returnStdout: true,
                        script: 'docker inspect --format="{{index .RepoDigests 0}}" "$IMAGE_NAME:$IMAGE_TAG"').trim()
                }
                sh 'echo "$IMAGE_REF" | tee reports/image-ref.txt'
                sh 'docker rmi $IMAGE_NAME:$IMAGE_TAG || true'   // l'image est sur Docker Hub : on libere le disque
            }
        }

        // ---------------------------------------------------------------------------
        // 11. SIGNATURE DE L'IMAGE (Cosign) - BLOQUANT
        //     Le pipeline signe l'EMPREINTE avec la cle privee (Jenkins Credentials, fichier
        //     chiffre + mot de passe) et y attache le SBOM sous forme d'attestation signee.
        //     Signature et attestation sont stockees sur Docker Hub, a cote de l'image.
        //     Cle + mot de passe plutot que keyless : le mode keyless exige une identite
        //     OIDC (GitHub Actions, Google...) qu'un Jenkins local ne possede pas.
        //     --tlog-upload=false : pas de publication dans le journal public Rekor
        //     (pipeline interne) ; la confiance repose sur la cle publique cosign.pub.
        // ---------------------------------------------------------------------------
        stage('sign_image') {
            steps {
                withCredentials([usernamePassword(credentialsId: 'dockerhub',
                                                  usernameVariable: 'DH_USER',
                                                  passwordVariable: 'DH_PASS'),
                                 file(credentialsId: 'cosign-key', variable: 'COSIGN_KEY'),
                                 string(credentialsId: 'cosign-password', variable: 'COSIGN_PASSWORD')]) {
                    sh '''
                        echo "$DH_PASS" | docker login -u "$DH_USER" --password-stdin
                        cosign sign --yes --key "$COSIGN_KEY" --tlog-upload=false "$IMAGE_REF"
                        cosign attest --yes --key "$COSIGN_KEY" --tlog-upload=false \
                          --type cyclonedx --predicate reports/sbom.cdx.json "$IMAGE_REF"
                        docker logout
                    '''
                }
            }
        }

        // ---------------------------------------------------------------------------
        // 12. VERIFICATION DE LA SIGNATURE - BLOQUANT
        //     "Aucun maillon ne fait confiance au precedent sans verifier" : avant tout
        //     deploiement, on prouve que l'image vient bien de CE pipeline (cle publique
        //     cosign.pub du depot). Image modifiee ou non signee -> pipeline arrete.
        // ---------------------------------------------------------------------------
        stage('verify_signature') {
            steps {
                sh 'cosign verify --key cosign.pub --insecure-ignore-tlog=true "$IMAGE_REF" > reports/cosign-verify.json'
                sh 'cosign verify-attestation --key cosign.pub --insecure-ignore-tlog=true --type cyclonedx "$IMAGE_REF" > /dev/null'
                echo 'Signature et SBOM atteste verifies : image autorisee au deploiement.'
            }
        }

        // ---------------------------------------------------------------------------
        // 13. DEPLOY STAGING (namespace devops-staging, NodePort 30090)
        //     Environnement de pre-production EPHEMERE : meme image (meme empreinte),
        //     memes manifestes durcis, sa propre base MySQL. Il est supprime juste apres
        //     le DAST (liberation de la RAM de la VM).
        // ---------------------------------------------------------------------------
        stage('deploy_staging') {
            steps {
                script { deployTo(env.STAGING_NS, env.STAGING_PORT) }
            }
        }

        // ---------------------------------------------------------------------------
        // 14. DAST sur le STAGING (OWASP ZAP baseline) - AVANT la production
        //     ZAP attaque l'application en fonctionnement dans le staging : si une faille
        //     est trouvee, la production n'est jamais touchee.
        //     Seuil : alerte High (riskcode 3) -> BLOQUANT ; Medium/Low -> rapport.
        //     zap-baseline.py renvoie 2 des qu'il y a un avertissement : on ne se fie donc
        //     pas a son code de sortie, c'est scripts/zap-gate.py qui decide a partir du
        //     rapport JSON (rapport absent = echec).
        // ---------------------------------------------------------------------------
        stage('dast_staging') {
            steps {
                sh '''
                    chmod 777 reports
                    docker run --rm --network host -v "$WORKSPACE/reports:/zap/wrk:rw" "$ZAP_IMAGE" \
                      zap-baseline.py -t "$STAGING_URL" -r zap-report.html -J zap-report.json || true
                    python3 scripts/zap-gate.py reports/zap-report.json
                '''
            }
            post {
                always {
                    publishHTML(target: [reportDir: 'reports', reportFiles: 'zap-report.html',
                                         reportName: 'Rapport DAST (ZAP)', keepAll: true,
                                         alwaysLinkToLastBuild: true, allowMissing: true])
                    // Staging ephemere : supprime des que le DAST est termine
                    sh 'kubectl delete namespace "$STAGING_NS" --ignore-not-found --timeout=180s || true'
                }
            }
        }

        // ---------------------------------------------------------------------------
        // 15. DEPLOY PRODUCTION (namespace devops, NodePort 30089) - DERNIERE ETAPE
        //     Atteinte uniquement si TOUS les controles precedents sont passes.
        //     La signature est verifiee une derniere fois juste avant le deploiement
        //     (controle d'admission), puis la MEME empreinte que celle testee en staging
        //     est deployee : rien n'est reconstruit pour la production.
        // ---------------------------------------------------------------------------
        stage('deploy_production') {
            steps {
                sh 'cosign verify --key cosign.pub --insecure-ignore-tlog=true "$IMAGE_REF" > /dev/null'
                script { deployTo(env.PROD_NS, env.PROD_PORT) }
            }
        }

        // ---------------------------------------------------------------------------
        // 16. SMOKE TEST DE SECURITE - BLOQUANT, juste apres la mise en production
        //     Rapide et non destructif :
        //       1. l'application repond
        //       2. les en-tetes de securite sont presents (CSP, nosniff, no-store)
        //       3. aucun endpoint d'administration expose (Swagger desactive)
        //     Echec -> ROLLBACK automatique vers la version precedente + pipeline rouge.
        // ---------------------------------------------------------------------------
        stage('smoke_test') {
            steps {
                script {
                    def rc = sh(returnStatus: true, script: '''
                        set -e
                        for i in $(seq 1 10); do curl -sf -o /dev/null "$APP_URL" && break; sleep 6; done
                        curl -sf -o /dev/null "$APP_URL"
                        H=$(curl -s -D - -o /dev/null "$APP_URL")
                        echo "$H" | grep -qi "content-security-policy"
                        echo "$H" | grep -qi "x-content-type-options: nosniff"
                        echo "$H" | grep -qi "cache-control: no-store"
                        CODE=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:30089/student/swagger-ui/index.html)
                        test "$CODE" != "200"
                        echo "Smoke test de securite : OK"
                    ''')
                    if (rc != 0) {
                        sh 'kubectl -n "$PROD_NS" rollout undo deployment/student-management-deployment || true'
                        error('Smoke test de securite en echec : rollback automatique effectue')
                    }
                }
            }
        }
    }

    // =====================================================================================
    //  APRES LE BUILD : nettoyage, historisation et notification
    // =====================================================================================
    post {
        always {
            // Securite : le staging ne doit jamais rester actif (meme si un stage a echoue)
            sh 'kubectl delete namespace "$STAGING_NS" --ignore-not-found --wait=false || true'
            withEnv(["BUILD_RESULT=${currentBuild.currentResult}"]) {
                sh 'python3 scripts/push-metrics.py'
            }
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
        }
        success {
            echo 'Pipeline DevSecOps reussi : image signee, testee en staging, deployee en production.'
        }
        failure {
            echo 'Pipeline BLOQUE : un controle de securite a echoue. Voir les rapports archives.'
            emailext(
                to: "${env.NOTIFY_TO}",
                mimeType: 'text/html',
                subject: "BLOQUE - ${env.JOB_NAME} #${env.BUILD_NUMBER} : un controle de securite a echoue",
                body: """<h2 style="color:#c0392b">Pipeline DevSecOps bloque</h2>
                         <p>Le build <b>#${env.BUILD_NUMBER}</b> a ete arrete par un controle de securite.
                         <b>Aucune version non validee n'a ete deployee en production.</b></p>
                         <p>Etape en echec et details : <a href="${env.BUILD_URL}console">log du build</a></p>
                         <p>Rapports de securite : <a href="${env.BUILD_URL}artifact/reports/">rapports archives</a></p>"""
            )
        }
        fixed {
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