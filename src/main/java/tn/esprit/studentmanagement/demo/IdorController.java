package tn.esprit.studentmanagement.demo;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tn.esprit.studentmanagement.repositories.EnrollmentRepository;

/**
 * [CORRIGE F7] IDOR : avant de renvoyer la note, on verifie que l'inscription
 * appartient bien a l'etudiant qui la demande. Sinon : 403 Forbidden.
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
                .map(enrollment -> {
                    if (enrollment.getStudent() == null
                            || !studentId.equals(enrollment.getStudent().getIdStudent())) {
                        return ResponseEntity.status(HttpStatus.FORBIDDEN).<Double>build();
                    }
                    return ResponseEntity.ok(enrollment.getGrade());
                })
                .orElse(ResponseEntity.notFound().build());
    }
}
