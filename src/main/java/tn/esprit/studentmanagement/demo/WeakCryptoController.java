package tn.esprit.studentmanagement.demo;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * [CORRIGE F5] Le mot de passe est envoye dans le corps de la requete (POST)
 * et non plus dans l'URL, qui finit dans les logs et l'historique.
 */
@RestController
@RequestMapping("/demo/crypto")
public class WeakCryptoController {

    @PostMapping("/hash")
    public String hash(@RequestBody String password) {
        return PasswordHasher.hash(password);
    }
}
