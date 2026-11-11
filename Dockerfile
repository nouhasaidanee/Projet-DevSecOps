# Image JRE minimale : uniquement ce qu'il faut pour executer Java (pas de compilateur)
FROM eclipse-temurin:17-jre-jammy

# Correctifs de securite du systeme de base appliques a chaque construction,
# puis creation d'un utilisateur sans privileges (moindre privilege)
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 app && \
    useradd --system --uid 10001 --gid app --no-create-home app

WORKDIR /app
COPY --chown=10001:10001 target/student-management-0.0.1-SNAPSHOT.jar app.jar

# L'application ne tourne jamais en root
USER 10001
EXPOSE 8089
ENTRYPOINT ["java", "-jar", "app.jar"]
