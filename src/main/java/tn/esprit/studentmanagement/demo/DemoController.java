package tn.esprit.studentmanagement.demo;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DemoController {

    @PersistenceContext
    private EntityManager em;

        @GetMapping("/demo/search")
    public Object search(@RequestParam String name) {
        return em.createNativeQuery("SELECT * FROM student WHERE first_name = :name")
                 .setParameter("name", name)
                 .getResultList();
    }
}