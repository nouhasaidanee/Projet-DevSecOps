package tn.esprit.studentmanagement.demo;

/**
 * [FAILLE DEMO F6] Secrets codes en dur (OWASP A07:2025 - Authentication Failures, CWE-798).
 * Ajoutee volontairement pour demontrer la detection des secrets
 * (hook pre-commit Gitleaks en local, puis Gitleaks dans Jenkins).
 * Ces identifiants sont FAUX : ils n'ouvrent aucun compte reel.
 * Correction attendue : supprimer les valeurs, les lire depuis des variables
 * d'environnement injectees par Jenkins Credentials / Secret Kubernetes, et considerer
 * tout secret pousse dans Git comme compromis (revocation + rotation).
 */
public final class CloudStorageConfig {

    public static final String AWS_ACCESS_KEY_ID = "AKIA4QZ7VXKD2HTB5LMN";
    public static final String AWS_SECRET_ACCESS_KEY = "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";
    public static final String ADMIN_PASSWORD = "Adm1n@Esprit2026";

    private CloudStorageConfig() {
    }
}
