package tn.esprit.studentmanagement.demo;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * [CORRIGE F5] Cryptographie faible : MD5 est remplace par BCrypt,
 * algorithme lent et sale, concu pour le stockage des mots de passe.
 */
public final class PasswordHasher {

    private static final PasswordEncoder ENCODER = new BCryptPasswordEncoder();

    private PasswordHasher() {
    }

    public static String hash(String password) {
        return ENCODER.encode(password);
    }
}
