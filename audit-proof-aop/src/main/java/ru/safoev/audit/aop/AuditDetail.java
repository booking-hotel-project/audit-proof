package ru.safoev.audit.aop;

import java.lang.annotation.Documented;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * A single key/value entry for {@link Audit#details()}.
 */
@Target({})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface AuditDetail {

    /**
     * Flat detail key.
     */
    String key();

    /**
     * SpEL expression resolving the detail value.
     */
    String value();
}
