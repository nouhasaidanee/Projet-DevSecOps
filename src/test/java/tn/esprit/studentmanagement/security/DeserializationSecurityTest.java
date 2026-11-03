package tn.esprit.studentmanagement.security;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.util.Base64;
import java.util.HashMap;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class DeserializationSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    private static String serialiser(Object objet) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(bos)) {
            oos.writeObject(objet);
        }
        return Base64.getEncoder().encodeToString(bos.toByteArray());
    }

    @Test
    void unObjetNonAutoriseEstRefuse() throws Exception {
        mockMvc.perform(post("/demo/import")
                        .contentType(MediaType.TEXT_PLAIN)
                        .content(serialiser(new HashMap<String, String>())))
                .andExpect(status().isBadRequest());
    }

    @Test
    void unTexteEstAccepte() throws Exception {
        mockMvc.perform(post("/demo/import")
                        .contentType(MediaType.TEXT_PLAIN)
                        .content(serialiser("bonjour")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("java.lang.String")));
    }
}
