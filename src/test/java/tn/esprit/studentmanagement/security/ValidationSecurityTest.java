package tn.esprit.studentmanagement.security;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Test de securite : les donnees invalides sont rejetees (400), les valides acceptees. */
@SpringBootTest
@AutoConfigureMockMvc
class ValidationSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void unEtudiantInvalideEstRefuse() throws Exception {
        mockMvc.perform(post("/students/createStudent")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"firstName\":\"\",\"lastName\":\"X\",\"email\":\"pas-un-email\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void unEtudiantValideEstAccepte() throws Exception {
        mockMvc.perform(post("/students/createStudent")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"firstName\":\"Alice\",\"lastName\":\"Ben Ali\",\"email\":\"alice@esprit.tn\"}"))
                .andExpect(status().isOk());
    }
}
