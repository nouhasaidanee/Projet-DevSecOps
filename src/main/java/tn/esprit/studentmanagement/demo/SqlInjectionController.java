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
 * [CORRIGE F1] Injection SQL : la valeur saisie est passee en parametre (:name),
 * elle n'est plus jamais concatenee dans la requete.
 */
@RestController
@RequestMapping("/demo/sqli")
public class SqlInjectionController {

    @PersistenceContext
    private EntityManager entityManager;

        @GetMapping("/search")
    @SuppressWarnings("unchecked")
    public List<Student> search(@RequestParam String name) {
        return entityManager
                .createNativeQuery("SELECT * FROM student WHERE first_name = :name", Student.class)
                .setParameter("name", name)
                .getResultList();
    }

}
