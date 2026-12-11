package ru.safoev.audit.demo;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithAnonymousUser;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:demo-api-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@AutoConfigureMockMvc
@WithMockUser
class AuditApiIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @WithAnonymousUser
    @Test
    void auditEndpointRequiresAuthentication() throws Exception {
        mockMvc.perform(get("/audit/verify"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void verifyUsesConfiguredDefaultChain() throws Exception {
        mockMvc.perform(get("/audit/verify"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.chainId").value("demo"))
                .andExpect(jsonPath("$.valid").value(true));
    }

    @Test
    void eventsEndpointReturnsPage() throws Exception {
        mockMvc.perform(get("/audit/events"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.items").isArray());
    }

    @Test
    void appendsDemoEventAndReadsItBack() throws Exception {
        mockMvc.perform(post("/demo/events")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "eventType": "HTTP_DEMO_EVENT",
                                  "success": true,
                                  "details": {"source": "mockmvc"}
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.eventType").value("HTTP_DEMO_EVENT"))
                .andExpect(jsonPath("$.details.source").value("mockmvc"));

        mockMvc.perform(post("/demo/checkpoints").with(csrf()))
                .andExpect(status().isOk());

        mockMvc.perform(get("/audit/events").param("eventType", "HTTP_DEMO_EVENT"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].eventType").value("HTTP_DEMO_EVENT"));
    }
}
