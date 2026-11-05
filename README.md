# Student Management — projet DevSecOps

API Spring Boot de gestion d'étudiants (étudiants, départements, inscriptions) avec MySQL,
pipeline Jenkins (Maven, SonarQube, Docker, Kubernetes).

Objectif du projet : transformer le pipeline DevOps existant en pipeline **DevSecOps**
(shift-left, SAST, SCA, scan de secrets, scan d'image, IaC, DAST, quality gates).

⚠️ Le package `tn.esprit.studentmanagement.demo` contient des failles **volontaires**
à but pédagogique. Voir [`docs/FAILLES-DEMO.md`](docs/FAILLES-DEMO.md).

Pipeline DevSecOps : declenchement automatique a chaque push (webhook GitHub).
