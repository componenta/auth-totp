# Changelog

## v3.3.0

- Add optional `PendingEnrollmentCancellationInterface` to cancel pending enrollment on the caller's writer without removing the current factor or its replay counter.

## v3.0.0 (2026-12-08)

### Fixed

- Roll back enrollment activation when its pending secret or accepted TOTP step
  expires while the UPDATE waits. Preserve any previously active factor and
  the caller's outer transaction.
- Recheck the configured TOTP window after verification commits. A code that
  leaves that window during UPDATE or COMMIT is rejected and stays consumed.
- Validate persisted active and pending parameters through `TotpCredential`
  before accepting a proof. Invalid metadata cannot activate a factor or
  advance its replay counter; valid model-supported parameters are retained.

### Dependency compatibility

- Require Componenta Auth 4, Auth Session 2 and Auth Session HTTP 3, including
  the CSRF 4 browser transport. Upgrade the authentication packages together;
  the previous Auth 3 and Session HTTP 2 dependency families are incompatible.
- Require `componenta/identity ^1.1.1`. The test matrix covers Clock 1.2 and 2.

### Migration

- Enrollment start and confirmation require an explicit
  `FactorManagementGuard` with an authoritative session registry, account
  admission, session-bound CSRF and a bounded assurance policy.

- `TotpManagerInterface::beginEnrollment()` accepts an optional fourth
  `?Closure $prepare` argument. Custom implementations must invoke it once with
  the proposed `TotpEnrollment` before modifying persistent state. Existing
  callers that omit the callback keep their original call syntax.
- Failed response preparation preserves the previous pending enrollment and
  active factor; complete output is staged before a successful replacement.

## v2.0.0 (2026-10-10)

### Dependency compatibility
- Upgrade required `componenta/auth-session-http` from `^1.0` to `^2.0.1`; this adopts `componenta/http-csrf-middleware ^3.0` transitively.
- Keep the TOTP enrollment and reauthentication public contracts while sharing Componenta Auth sessions and their existing issuer.
- Update the main branch alias to `2.0.x-dev`.

### Migration
- Update the browser session transport and CSRF middleware as a compatible set; this major release cannot be installed with the old session-http 1.x family.
- Unsafe CSRF-protected browser operations require valid Origin/Referer and token validation; no permissive fallback is introduced.
- Verify actual session, account and CSRF flows after updating on PHP 8.4 / 8.5.

### Verification
- The release workflow checks Composer metadata, dependency advisories, PHPStan, and PHPUnit on PHP 8.4 and 8.5 before it publishes the stable GitHub tag.
