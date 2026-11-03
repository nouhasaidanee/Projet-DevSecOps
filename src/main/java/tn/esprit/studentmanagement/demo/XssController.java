package tn.esprit.studentmanagement.demo;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

/**
 * [CORRIGE F2] XSS : la valeur saisie est encodee (HtmlUtils.htmlEscape)
 * avant d'etre inseree dans la page. "<script>" est affiche comme du texte, jamais execute.
 */
@RestController
@RequestMapping("/demo/xss")
public class XssController {

    @GetMapping(value = "/hello", produces = MediaType.TEXT_HTML_VALUE)
    public String hello(@RequestParam String name) {
        return "<html><body><h1>Bonjour " + HtmlUtils.htmlEscape(name) + "</h1></body></html>";
    }
}
