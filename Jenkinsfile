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
        timeout(time: 60, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }

    // Execution automatique : Jenkins verifie le depot toutes les 5 minutes
    triggers {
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
        }
    }
}
