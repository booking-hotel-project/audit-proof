package ru.safoev.audit.starter;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Secures the audit API when Spring Security is on the classpath.
 *
 * <p>The generated chain authenticates all requests by default. Define your
 * own {@link SecurityFilterChain} if some endpoints must stay public; this
 * auto-configuration backs off and the application must protect
 * {@code /audit/**} itself.
 */
@AutoConfiguration(after = AuditProofWebAutoConfiguration.class, before = SecurityAutoConfiguration.class)
@ConditionalOnClass({SecurityFilterChain.class, HttpSecurity.class})
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "audit-proof", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(prefix = "audit-proof.web", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(
        prefix = "audit-proof.web.security",
        name = "enabled",
        havingValue = "true",
        matchIfMissing = true
)
@ConditionalOnMissingBean(SecurityFilterChain.class)
public class AuditProofSecurityAutoConfiguration {

    @Bean
    public SecurityFilterChain auditProofSecurityFilterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/audit/**").authenticated()
                .anyRequest().authenticated());
        http.httpBasic(Customizer.withDefaults());
        return http.build();
    }
}
