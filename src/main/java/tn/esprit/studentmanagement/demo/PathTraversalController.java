package tn.esprit.studentmanagement.demo;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * [FAILLE DEMO F3] Path traversal (OWASP A01:2025 - Broken Access Control, CWE-22).
 * Ajoutee volontairement pour demontrer la detection SAST.
 * Le nom de fichier n'est pas valide : "../" permet de sortir du dossier autorise.
 * Exemple d'attaque : /demo/files/download?file=../../../etc/passwd
 * Correction attendue : normaliser le chemin et verifier qu'il reste dans BASE_DIR.
 */
@RestController
@RequestMapping("/demo/files")
public class PathTraversalController {

    private static final String BASE_DIR = "/tmp/student-files/";

    @GetMapping("/download")
    public ResponseEntity<byte[]> download(@RequestParam String file) throws IOException {
        Path path = Paths.get(BASE_DIR + file);
        return ResponseEntity.ok(Files.readAllBytes(path));
    }
}
