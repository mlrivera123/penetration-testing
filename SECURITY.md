# Security Notes

This repository contains an internal employee portal. The application handles
authentication, employee data, uploaded documents, and administrative actions,
so security-sensitive behavior should be treated as part of the core design.

## Required Environment Variables

- `JWT_SECRET`
- `MONGO_URI`
- `ALLOWED_ORIGINS`
- `MAX_BODY_SIZE`
- `MAX_UPLOAD_BYTES`
- `RATE_LIMIT_MAX`
- `RATE_LIMIT_LOGIN_MAX`

Do not hardcode secrets in source files. Store them in a deployment-managed
secret store or environment configuration and rotate them if exposure is
suspected.

## Authentication And Sessions

- JWTs must be verified with an explicit algorithm allowlist.
- Never allow unsigned tokens or custom token parsing shortcuts.
- Browser session cookies must remain `HttpOnly` and should use `Secure` in
  production.
- If token structure changes, preserve issuer and claim validation.

## Authorization

- Every admin route must include `requireAdmin`.
- Object-level access checks are required for employee records and documents.
- Do not trust client-supplied ownership, department, or role fields.
- Use allowlists for writable profile fields to prevent mass assignment.

## Input Handling

- Validate request bodies before using them in database queries.
- Treat nested objects as untrusted input and keep prototype-pollution
  protections in place.
- Do not introduce generic deserialization helpers for untrusted data.
- Administrative configuration endpoints must accept plain JSON objects only.

## Passwords And Secrets

- Passwords must be stored as hashes, never plaintext.
- Reset tokens should be stored hashed if persisted.
- Sensitive database fields such as API keys and reset tokens should remain
  excluded from normal query results.

## File Security

- Downloads must be based on document metadata, not user-supplied filesystem
  paths.
- Keep file path validation that ensures reads and deletes stay inside the
  managed upload directory.
- Restrict uploads by file size and allowlisted MIME types/extensions.
- Enforce document-level authorization on list, download, and delete actions.

## Error Handling And Monitoring

- Do not return stack traces to production clients.
- Keep audit logging for login, admin, and file actions.
- Maintain rate limits on authentication and high-risk endpoints.

## Dependency Hygiene

- Remove unused packages, especially libraries previously associated with
  insecure patterns.
- Run dependency audits and secret scanning in CI before release.

## When Modifying Security-Critical Code

Before merging changes to authentication, authorization, file handling, or
admin features:

1. Confirm the route still enforces the intended access control.
2. Confirm untrusted input is validated and sanitized.
3. Confirm sensitive fields are not exposed in responses.
4. Re-test negative cases, not just successful requests.
