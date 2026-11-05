// =====================================================================
// Pipeline DevSecOps - Student Management
// Chaque stage de securite est bloquant ou non selon la politique definie
// dans docs/quality-gates.md. Aucun secret n'est ecrit ici : ils sont
// injectes depuis Jenkins Credentials.
// =====================================================================
pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
        timeout(time: 60, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }

    // Execution automatique : Jenkins verifie le depot toutes les 5 minutes
    triggers {
        githubPush()   // declenchement immediat via webhook GitHub
        pollSCM('H/5 * * * *')
    }

    environment {
        IMAGE_NAME  = 'nouhasd/student-management'
        IMAGE_TAG   = "${env.BUILD_NUMBER}"
        TRIVY_CACHE = '/var/cache/trivy'
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
                sh 'mkdir -p reports'
            }
        }

        // 1. SECRETS - BLOQUANT : tout secret detecte arrete le pipeline
        stage('secrets_scan') {
            steps {
                sh 'gitleaks dir . --config .gitleaks.toml --redact --no-banner --report-format json --report-path reports/gitleaks.json'
            }
        }

        // 2. BUILD + TESTS DE SECURITE - BLOQUANT (+ couverture JaCoCo)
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

        // 3. SAST SonarQube - BLOQUANT via le quality gate DevSecOps-Gate
        //    (le scanner attend lui-meme le verdict : pas de webhook, cf. protection SSRF)
        stage('sast_sonarqube') {
            steps {
                withSonarQubeEnv('SonarQube') {
                    sh 'mvn -B org.sonarsource.scanner.maven:sonar-maven-plugin:sonar -Dsonar.projectKey=student-management -Dsonar.qualitygate.wait=true -Dsonar.qualitygate.timeout=300'
                }
            }
        }

        // 4. SAST Semgrep - BLOQUANT (analyse de flux : injections SQL, path traversal...)
        stage('sast_semgrep') {
            steps {
                sh 'semgrep scan --config p/java --metrics=off --error --json --output reports/semgrep.json src/'
            }
        }

        // 5. SCA - BLOQUANT sur CRITICAL, simple rapport pour HIGH
        //    (.trivyignore contient les exemptions justifiees)
        stage('scan_dependencies') {
            steps {
                sh 'trivy fs pom.xml --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --scanners vuln --severity HIGH,CRITICAL --format json --output reports/trivy-fs.json'
                sh 'trivy fs pom.xml --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --scanners vuln --severity CRITICAL --exit-code 1'
            }
        }

        // 6. IaC - NON BLOQUANT (avertissement) : "observer avant de bloquer"
        stage('iac_scan') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh 'checkov -d k8s/ --compact --quiet | tee reports/checkov-k8s.txt; exit ${PIPESTATUS[0]}'
                }
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh 'hadolint Dockerfile | tee reports/hadolint.txt'
                }
            }
        }

        // 7. BUILD de l'image (tag = numero de build, plus jamais :latest)
        stage('docker_build') {
            steps {
                sh 'docker build -t $IMAGE_NAME:$IMAGE_TAG .'
            }
        }

        // 8. SCAN de l'image - BLOQUANT sur CRITICAL disposant d'un correctif
        stage('docker_scan') {
            steps {
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --severity HIGH,CRITICAL --format json --output reports/trivy-image.json'
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --severity CRITICAL --ignore-unfixed --exit-code 1'
            }
        }

        // 9. SBOM - inventaire des composants (tracabilite / EU Cyber Resilience Act)
        stage('sbom') {
            steps {
                sh 'trivy image $IMAGE_NAME:$IMAGE_TAG --cache-dir $TRIVY_CACHE --skip-java-db-update --timeout 30m --format cyclonedx --output reports/sbom.cdx.json'
            }
        }

        // 10. PUSH - uniquement si tous les controles precedents sont passes
        //     Les identifiants viennent de Jenkins Credentials (jamais ecrits en clair)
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
        // 11. DEPLOY - le Secret est cree a partir de Jenkins Credentials (jamais ecrit dans Git)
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

        // 12. DAST - ZAP attaque l'application EN FONCTIONNEMENT (non bloquant : observer avant de bloquer)
        stage('dast') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        chmod 777 reports
                        docker run --rm --network host -v "$WORKSPACE/reports:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
                          zap-baseline.py -t http://localhost:30089/student/students/getAllStudents \
                          -r zap-report.html -J zap-report.json
                    '''
                }
            }
            post {
                always {
                    publishHTML(target: [reportDir: 'reports', reportFiles: 'zap-report.html',
                                         reportName: 'Rapport DAST (ZAP)', keepAll: true,
                                         alwaysLinkToLastBuild: true, allowMissing: true])
                }
            }
        }

    }

    post {
        always {
            // Tous les rapports de securite sont conserves avec chaque build
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
        }
        success {
            echo 'Pipeline DevSecOps reussi : tous les controles de securite sont passes.'
        }
        failure {
            echo 'Pipeline BLOQUE : un controle de securite a echoue. Voir les rapports archives.'
            emailext(
                to: 'nouha.saidane@esprit.tn',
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
            emailext(
                to: 'nouha.saidane@esprit.tn',
                mimeType: 'text/html',
                subject: "REPARE - ${env.JOB_NAME} #${env.BUILD_NUMBER} : tous les controles passent",
                body: """<h2 style="color:#27ae60">Pipeline DevSecOps repare</h2>
                         <p>Le build <b>#${env.BUILD_NUMBER}</b> passe de nouveau tous les controles de securite.</p>
                         <p><a href="${env.BUILD_URL}">Voir le build</a></p>"""
            )
        }
    }
}
