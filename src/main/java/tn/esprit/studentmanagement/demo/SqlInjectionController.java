package tn.esprit.studentmanagement.demo;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tn.esprit.studentmanagement.entities.Student;

import java.util.List;

/**
 * [FAILLE DEMO F1] Injection SQL (OWASP A05:2025 - Injection, CWE-89).
 * Ajoutee volontairement pour demontrer la detection SAST.
 * Le parametre "name" est concatene directement dans une requete SQL native.
 * Exemple d'attaque : /demo/sqli/search?name=' OR '1'='1
 * Correction attendue : requete parametree (setParameter) ou methode JPA derivee.
 */
@RestController
@RequestMapping("/demo/sqli")
public class SqlInjectionController {

    @PersistenceContext
    private EntityManager entityManager;

    @GetMapping("/search")
    @SuppressWarnings("unchecked")
    public List<Student> search(@RequestParam String name) {
        String sql = "SELECT * FROM student WHERE first_name = '" + name + "'";
        return entityManager.createNativeQuery(sql, Student.class).getResultList();
    }
}
