package tn.esprit.studentmanagement.demo;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * [FAILLE DEMO F2] Cross-Site Scripting reflechi (OWASP A05:2025 - Injection, CWE-79).
 * Ajoutee volontairement pour demontrer la detection SAST et DAST (ZAP).
 * Le parametre "name" est renvoye dans une page HTML sans encodage.
 * Exemple d'attaque : /demo/xss/hello?name=<script>alert(1)</script>
 * Correction attendue : encoder la sortie (HtmlUtils.htmlEscape) ou renvoyer du JSON.
 */
@RestController
@RequestMapping("/demo/xss")
public class XssController {

    @GetMapping(value = "/hello", produces = MediaType.TEXT_HTML_VALUE)
    public String hello(@RequestParam String name) {
        return "<html><body><h1>Bonjour " + name + "</h1></body></html>";
    }
}
