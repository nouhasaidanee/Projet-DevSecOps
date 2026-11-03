package tn.esprit.studentmanagement.demo;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.util.Base64;

/**
 * [CORRIGE F4] Deserialisation non securisee : un filtre en liste blanche
 * n'autorise que les objets String. Tout autre type est rejete AVANT d'etre reconstruit.
 */
@RestController
@RequestMapping("/demo/import")
public class DeserializationController {

    @PostMapping
    public ResponseEntity<String> importData(@RequestBody String base64Payload)
            throws IOException, ClassNotFoundException {
        byte[] data = Base64.getDecoder().decode(base64Payload);
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.lang.String;!*"));
            Object imported = ois.readObject();
            return ResponseEntity.ok("Objet importe : " + imported.getClass().getName());
        } catch (InvalidClassException e) {
            return ResponseEntity.badRequest().body("Type d'objet refuse");
        }
    }
}
