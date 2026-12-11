package ru.safoev.audit.web;

/**
 * Stable error body for the audit API.
 */
public record AuditErrorResponse(String code, String message) {
}
