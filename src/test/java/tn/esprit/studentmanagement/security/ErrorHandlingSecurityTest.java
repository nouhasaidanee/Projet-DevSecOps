package tn.esprit.studentmanagement.security;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class ErrorHandlingSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void unDepartementInexistantRenvoie404SansDetailTechnique() throws Exception {
        mockMvc.perform(get("/Depatment/getDepartment/999999"))
                .andExpect(status().isNotFound())
                .andExpect(content().string(not(containsString("Exception"))));
    }

    @Test
    void unEtudiantInexistantRenvoie404() throws Exception {
        mockMvc.perform(get("/students/getStudent/999999"))
                .andExpect(status().isNotFound());
    }
}
