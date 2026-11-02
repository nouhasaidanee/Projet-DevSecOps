package tn.esprit.studentmanagement.demo;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * [FAILLE DEMO F5] Cryptographie faible (OWASP A04:2025 - Cryptographic Failures, CWE-327/CWE-916).
 * Ajoutee volontairement pour demontrer la detection SAST.
 * MD5 est casse et trop rapide : inadapte au stockage de mots de passe (pas de sel, pas de cout).
 * Correction attendue : BCryptPasswordEncoder (ou Argon2) de Spring Security.
 */
public final class PasswordHasher {

    private PasswordHasher() {
    }

    public static String hash(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
