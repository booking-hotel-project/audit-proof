package ru.safoev.audit.core;

import java.util.List;

/**
 * Page of audit data.
 */
public record PageResult<T>(
        List<T> items,
        int page,
        int size,
        long total
) {

    public PageResult {
        if (items == null) {
            throw new IllegalArgumentException("items must not be null");
        }
        if (page < 0) {
            throw new IllegalArgumentException("page must be >= 0");
        }
        if (size <= 0) {
            throw new IllegalArgumentException("size must be > 0");
        }
        if (total < 0) {
            throw new IllegalArgumentException("total must be >= 0");
        }
        items = List.copyOf(items);
    }
}
