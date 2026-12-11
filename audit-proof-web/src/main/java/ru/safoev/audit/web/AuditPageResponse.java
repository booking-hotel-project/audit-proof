package ru.safoev.audit.web;

import ru.safoev.audit.core.PageResult;

import java.util.List;

/**
 * Stable pagination envelope for the web API.
 */
public record AuditPageResponse<T>(
        List<T> items,
        int page,
        int size,
        long total
) {

    public static <T> AuditPageResponse<T> from(PageResult<T> page) {
        return new AuditPageResponse<>(page.items(), page.page(), page.size(), page.total());
    }
}
