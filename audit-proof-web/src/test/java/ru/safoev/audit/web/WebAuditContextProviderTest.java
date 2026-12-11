package ru.safoev.audit.web;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import ru.safoev.audit.core.AuditContext;

import static org.assertj.core.api.Assertions.assertThat;

class WebAuditContextProviderTest {

    @AfterEach
    void clearRequestContext() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void usesSocketAddressByDefault() {
        MockHttpServletRequest request = request();
        request.addHeader("X-Forwarded-For", "203.0.113.7, 10.0.0.2");

        AuditContext context = new WebAuditContextProvider().current();

        assertThat(context.ipAddress()).isEqualTo("10.0.0.1");
    }

    @Test
    void trustsFirstForwardedAddressWhenEnabled() {
        MockHttpServletRequest request = request();
        request.addHeader("X-Forwarded-For", "203.0.113.7, 10.0.0.2");

        AuditContext context = new WebAuditContextProvider(true).current();

        assertThat(context.ipAddress()).isEqualTo("203.0.113.7");
    }

    @Test
    void readsRequestIdFromHeader() {
        MockHttpServletRequest request = request();
        request.addHeader("X-Request-ID", "req-123");

        AuditContext context = new WebAuditContextProvider().current();

        assertThat(context.requestId()).isEqualTo("req-123");
    }

    private static MockHttpServletRequest request() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("10.0.0.1");
        request.addHeader("User-Agent", "JUnit");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        return request;
    }
}
