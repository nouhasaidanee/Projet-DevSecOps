package tn.esprit.studentmanagement.demo;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.security.NoSuchAlgorithmException;

/**
 * [FAILLE DEMO F5] Utilisation du hachage MD5 (voir PasswordHasher).
 * Le mot de passe transite en plus dans l'URL (il apparaitra dans les logs).
 */
@RestController
@RequestMapping("/demo/crypto")
public class WeakCryptoController {

    @GetMapping("/hash")
    public String hash(@RequestParam String password) throws NoSuchAlgorithmException {
        return PasswordHasher.hash(password);
    }
}
