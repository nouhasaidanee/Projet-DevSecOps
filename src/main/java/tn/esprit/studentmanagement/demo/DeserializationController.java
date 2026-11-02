package tn.esprit.studentmanagement.demo;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.util.Base64;

/**
 * [FAILLE DEMO F4] Deserialisation non securisee (OWASP A08:2025, CWE-502).
 * Ajoutee volontairement pour demontrer la detection SAST.
 * Un objet Java envoye par le client est deserialise sans aucun controle.
 * Combinee a commons-collections 3.2.1 (F8), elle peut mener a une execution de code.
 * Correction attendue : ne jamais deserialiser de donnees non fiables ; utiliser du JSON
 * avec un DTO, ou a defaut un filtre ObjectInputFilter en liste blanche.
 */
@RestController
@RequestMapping("/demo/import")
public class DeserializationController {

    @PostMapping
    public String importData(@RequestBody String base64Payload) throws IOException, ClassNotFoundException {
        byte[] data = Base64.getDecoder().decode(base64Payload);
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            Object imported = ois.readObject();
            return "Objet importe : " + imported.getClass().getName();
        }
    }
}
