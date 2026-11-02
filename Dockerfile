# Image JRE : seulement ce qu'il faut pour exécuter Java (pas de compilateur)
FROM eclipse-temurin:17-jre-jammy

# Création d'un utilisateur sans privilèges (moindre privilège)
RUN groupadd --system --gid 10001 app && \
    useradd --system --uid 10001 --gid app --no-create-home app

WORKDIR /app
COPY --chown=10001:10001 target/student-management-0.0.1-SNAPSHOT.jar app.jar

# L'application ne tourne plus en root
USER 10001

# Le vrai port de l'application
EXPOSE 8089
ENTRYPOINT ["java", "-jar", "app.jar"]
