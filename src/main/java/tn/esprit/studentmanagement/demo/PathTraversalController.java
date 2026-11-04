package tn.esprit.studentmanagement.demo;

import org.springframework.http.HttpStatus;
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
 * [CORRIGE F3] Path traversal : le chemin demande est normalise (resolution des "../"),
 * puis on verifie qu'il reste dans le dossier autorise. Sinon : 403 Forbidden.
 */
@RestController
@RequestMapping("/demo/files")
public class PathTraversalController {

    private static final Path BASE_DIR = Paths.get("/var/lib/student-management/files").toAbsolutePath().normalize();

    @GetMapping("/download")
    public ResponseEntity<byte[]> download(@RequestParam String file) throws IOException {
        Path path = BASE_DIR.resolve(file).normalize();
        if (!path.startsWith(BASE_DIR)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
        return ResponseEntity.ok(Files.readAllBytes(path));
    }
}
