package ru.safoev.audit.web;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.MDC;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import ru.safoev.audit.core.AuditContext;
import ru.safoev.audit.core.AuditContextProvider;

/**
 * Resolves audit metadata from the current servlet request.
 *
 * <p>The request id is taken from {@code X-Request-ID}, then from the
 * {@code requestId} MDC key. Client IP is the socket address by default.
 * Forwarded headers are used only when {@code trustForwardedHeaders} is
 * enabled, because clients can spoof them. Values are truncated to the
 * database column limits.
 */
public class WebAuditContextProvider implements AuditContextProvider {

    private static final int REQUEST_ID_MAX_LENGTH = 64;
    private static final int IP_MAX_LENGTH = 45;
    private static final int USER_AGENT_MAX_LENGTH = 512;

    private final boolean trustForwardedHeaders;

    public WebAuditContextProvider() {
        this(false);
    }

    public WebAuditContextProvider(boolean trustForwardedHeaders) {
        this.trustForwardedHeaders = trustForwardedHeaders;
    }

    @Override
    public AuditContext current() {
        if (!(RequestContextHolder.getRequestAttributes()
                instanceof ServletRequestAttributes attributes)) {
            return AuditContext.empty();
        }

        HttpServletRequest request = attributes.getRequest();
        String requestId = firstNonBlank(
                request.getHeader("X-Request-ID"),
                MDC.get("requestId")
        );
        String ipAddress = trustForwardedHeaders
                ? firstNonBlank(
                        firstForwardedFor(request.getHeader("X-Forwarded-For")),
                        request.getHeader("X-Real-IP"),
                        request.getRemoteAddr()
                )
                : request.getRemoteAddr();
        String userAgent = request.getHeader("User-Agent");

        return new AuditContext(
                truncate(requestId, REQUEST_ID_MAX_LENGTH),
                truncate(ipAddress, IP_MAX_LENGTH),
                truncate(userAgent, USER_AGENT_MAX_LENGTH)
        );
    }

    private static String firstForwardedFor(String value) {
        if (value == null) {
            return null;
        }
        int comma = value.indexOf(',');
        return comma < 0 ? value : value.substring(0, comma);
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value.trim();
            }
        }
        return null;
    }

    private static String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.length() <= maxLength ? trimmed : trimmed.substring(0, maxLength);
    }
}
