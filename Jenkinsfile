pipeline {
    agent any

    stages {
        stage('Checkout SCM') {
            steps {
                checkout([$class: 'GitSCM',
                          branches: [[name: '*/main']],
                          userRemoteConfigs: [[url: 'https://github.com/charfaaa/cherif.git',
                                               credentialsId: 'github-pat-charfaaa']]])
            }
        }

        stage('MVN CLEAN') {
            steps {
                sh 'mvn clean'
            }
        }

        stage('MVN COMPILE') {
            steps {
                sh 'mvn compile'
            }
        }

        stage('MVN SONARQUBE') {
            steps {
                sh 'mvn sonar:sonar -Dsonar.host.url=http://localhost:9000 -Dsonar.login=32c18c635ee6dc192a86ba9ee435c795d53b0aa6'
            }
        }

        stage('Build App') {
            steps {
                sh 'mvn clean package -DskipTests'
            }
        }

        stage('Build Docker Image') {
            steps {
                script {
                    def imageTag = env.BUILD_NUMBER
                    sh "docker build -t charfaaa/student-management:${imageTag} ."
                    sh "docker tag charfaaa/student-management:${imageTag} registry.hub.docker.com/charfaaa/student-management:${imageTag}"
                    sh "docker tag charfaaa/student-management:${imageTag} registry.hub.docker.com/charfaaa/student-management:latest"
                }
            }
        }

        stage('Push to Docker Hub') {
            steps {
                script {
                    withDockerRegistry([credentialsId: 'docker-hub-credentials', url: 'https://registry.hub.docker.com']) {
                        def imageTag = env.BUILD_NUMBER
                        sh "docker push registry.hub.docker.com/charfaaa/student-management:${imageTag}"
                        sh "docker push registry.hub.docker.com/charfaaa/student-management:latest"
                    }
                }
            }
        }

        stage('Kubernetes Deploy') {
            steps {
                sh '''
                    echo "=== Starting Kubernetes Deployment ==="
                    
                    # Ensure namespace exists
                    kubectl get ns devops || kubectl create ns devops
                    
                    # Force delete the old deployment to fix "immutable selector" error
                    echo "Deleting old student-management-deployment (if exists)..."
                    kubectl delete deployment student-management-deployment -n devops --force --grace-period=0 || true
                    
                    # Apply all Kubernetes resources in correct order
                    echo "Applying Kubernetes manifests..."
                    kubectl apply -f k8s/pv-sql.yaml -n devops
                    kubectl apply -f k8s/pvc-sql.yaml -n devops
                    kubectl apply -f k8s/deploy-sql.yaml -n devops
                    kubectl apply -f k8s/service-sql.yaml -n devops
                    
                    kubectl apply -f k8s/configmap-spring.yaml -n devops
                    kubectl apply -f k8s/secret-spring.yaml -n devops
                    kubectl apply -f k8s/deploy-spring.yaml -n devops
                    kubectl apply -f k8s/service-spring.yaml -n devops
                    
                    echo "=== All Kubernetes resources applied successfully ==="
                '''
            }
        }

        stage('Check Deployment Status') {
            steps {
                sh '''
                    echo "Waiting for MySQL and Spring Boot deployments to be ready..."
                    kubectl rollout status deployment/mysql-deployment -n devops --timeout=60s || true
                    kubectl rollout status deployment/student-management-deployment -n devops --timeout=120s || true
                '''
            }
        }
    }

    post {
        always {
            echo 'Pipeline terminé !'
        }
        success {
            echo ' Pipeline executed successfully!'
        }
        failure {
            echo ' Pipeline failed. Check the logs above.'
        }
    }
}