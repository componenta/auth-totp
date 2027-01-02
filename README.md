# Componenta Auth TOTP

## Cancel a pending enrollment

Inject `PendingEnrollmentCancellationInterface` using the same `DatabaseTotpManager` and writer as the account transaction.
Call `cancelPendingEnrollment($subjectId)` under the account lock during recovery.
Repeated calls are safe. The active factor and last consumed step survive.
Use `disable()` to remove both active and pending credentials.

## Strict timing and required factors

Choose `window: 0, strictTiming: true` together. Only the current step is accepted. Inventory persisted active and pending periods before deployment and securely re-enroll devices above 30 seconds. Ensure synchronized clocks. The default still accepts a one-step window. Confirmation consumes its step.

Pass `(new TotpFactor($manager, $readCode))(...)` under the totp key to RequiredFactorsAuthenticator from componenta/auth ^5.1. Read the original string from the trusted request context. Check the owner before spending quota. Configure SessionDeniedResponseFactory for protected reauthentication. Use separate enrollment and replacement policies, and revoke prior access after replacement.

Encrypted TOTP enrollment and reauthentication for Componenta Auth 5.

The package uses `spomky-labs/otphp` for RFC 6238 verification and libsodium
XChaCha20-Poly1305 for secret encryption at rest.

Security properties:

- raw TOTP secrets are returned only during enrollment and are never stored;
- database rows contain authenticated ciphertext + nonce + key id;
- accepted time steps are persisted and cannot be replayed;
- enrollment must be confirmed with a valid code before the credential becomes active;
- pending enrollment secrets expire after a bounded server-side TTL (10 minutes by default);
- TOTP evidence adds a possession factor but never claims phishing resistance;
- successful reauthentication rotates the active `SessionCredential`.

Enrollment activation checks both the pending TTL and the accepted code step
after its conditional write, before committing. A late activation is rolled back,
including any replacement of the existing factor. Verification checks the
configured time window after its claim commits; an expired proof returns `false`
and the claimed step remains consumed. Clock failures propagate; they roll back
an uncommitted activation but cannot undo a committed verification claim.

The active credential returned by `find()` carries the creation and confirmation
times of its own enrollment. Starting a replacement leaves the active dates
unchanged. Confirming it switches both dates together with the secret.

Pending and active credentials use the same persisted-parameter validation as
`TotpCredential`: 6–8 digits, a 15–120 second period, and SHA-1, SHA-256 or SHA-512
(case-insensitive). Invalid stored parameters raise `InvalidArgumentException`
before secret verification or a state update. Rejected enrollment preserves the
existing factor; rejected verification leaves the replay counter unchanged.

## Requirements

PHP 8.4 or newer, `cycle/database ^2.24.2`, and the coordinated Componenta Auth 5 dependencies:
`componenta/auth ^5.0`, `componenta/auth-session ^2.1` and
`componenta/auth-session-http ^4.3`. The browser transport uses
`componenta/http-csrf-middleware ^4.0.2`. Unsafe CSRF-protected requests require
valid Origin/Referer evidence and an admitted CSRF token.

Upgrade these packages together. Session issuance uses the shared Componenta
Auth session APIs. See [CHANGELOG.md](CHANGELOG.md) for migration details.

Enrollment JSON uses the shared Auth HTTP JSON body and response header
helpers. Serialization, stream and header failures do not report a successful
enrollment response and are sanitized without retaining secret-bearing causes.

Enrollment start stages response headers and the full JSON body before storing
a replacement pending secret. A failure during preparation preserves the
previous pending enrollment and does not change the active factor. Custom
TotpManagerInterface implementations must honor the optional fourth
preparation callback before persisting; see CHANGELOG.md. A response must only
be delivered after persistence succeeds. Delivery failures after persistence
cannot be rolled back by this contract.

Enrollment confirmation prepares its 204 response, including non-cacheable
headers, before calling the manager to activate the pending factor. A response
factory or header failure leaves the factor pending and retryable; a network
failure after activation cannot be rolled back by this guarantee.

### Enrollment issuance deadline

The pending enrollment lifetime starts after the preparation callback. The
manager checks expiry after writing the new pending secret, inside a
transaction. Failure before commit preserves the prior pending enrollment.
After transaction completion it checks expiry again; a late or failed clock
read clears only the exact new pending ciphertext, without disabling an
active factor or restoring a previously replaced enrollment. Prepared output
from a failed operation must be discarded.
