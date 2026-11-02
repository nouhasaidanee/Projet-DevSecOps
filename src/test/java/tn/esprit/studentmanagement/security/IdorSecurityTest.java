package tn.esprit.studentmanagement.security;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import tn.esprit.studentmanagement.entities.Enrollment;
import tn.esprit.studentmanagement.entities.Student;
import tn.esprit.studentmanagement.repositories.EnrollmentRepository;
import tn.esprit.studentmanagement.repositories.StudentRepository;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Test unitaire de securite (chapitre "Development Phase" : Authorization / IDOR).
 * Il ECHOUE tant que la faille F7 n'est pas corrigee : c'est voulu,
 * le stage de tests du pipeline doit alors bloquer le build.
 */
@SpringBootTest
@AutoConfigureMockMvc
class IdorSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private StudentRepository studentRepository;

    @Autowired
    private EnrollmentRepository enrollmentRepository;

    @Test
    void unEtudiantNePeutPasLireLaNoteDUnAutreEtudiant() throws Exception {
        Student alice = new Student();
        alice.setFirstName("Alice");
        alice = studentRepository.save(alice);

        Student bob = new Student();
        bob.setFirstName("Bob");
        bob = studentRepository.save(bob);

        Enrollment inscriptionDeBob = new Enrollment();
        inscriptionDeBob.setStudent(bob);
        inscriptionDeBob.setGrade(15.5);
        inscriptionDeBob = enrollmentRepository.save(inscriptionDeBob);

        // Alice demande la note de Bob : l'API doit refuser (403 Forbidden)
        mockMvc.perform(get("/demo/idor/enrollments/{id}/grade", inscriptionDeBob.getIdEnrollment())
                        .param("studentId", alice.getIdStudent().toString()))
                .andExpect(status().isForbidden());
    }
}
