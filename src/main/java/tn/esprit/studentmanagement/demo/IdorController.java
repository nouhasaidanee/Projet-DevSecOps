package tn.esprit.studentmanagement.demo;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tn.esprit.studentmanagement.repositories.EnrollmentRepository;

/**
 * [FAILLE DEMO F7] IDOR - Insecure Direct Object Reference
 * (OWASP A01:2025 - Broken Access Control, CWE-639).
 * Ajoutee volontairement pour demontrer un TEST UNITAIRE DE SECURITE (IdorSecurityTest).
 * "studentId" simule l'etudiant connecte (l'API n'a pas encore d'authentification).
 * La note est renvoyee sans verifier que l'inscription appartient bien a cet etudiant :
 * Alice peut lire la note de Bob en changeant simplement l'identifiant dans l'URL.
 * Correction attendue : verifier le proprietaire de la ressource et renvoyer 403 sinon.
 */
@RestController
@RequestMapping("/demo/idor")
public class IdorController {

    private final EnrollmentRepository enrollmentRepository;

    public IdorController(EnrollmentRepository enrollmentRepository) {
        this.enrollmentRepository = enrollmentRepository;
    }

    @GetMapping("/enrollments/{enrollmentId}/grade")
    public ResponseEntity<Double> getGrade(@PathVariable Long enrollmentId,
                                           @RequestParam Long studentId) {
        return enrollmentRepository.findById(enrollmentId)
                .map(enrollment -> ResponseEntity.ok(enrollment.getGrade()))
                .orElse(ResponseEntity.notFound().build());
    }
}
