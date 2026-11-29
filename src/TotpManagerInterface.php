<?php

declare(strict_types=1);

namespace Componenta\Auth\Totp;

use Componenta\Identity\UuidInterface;

interface TotpManagerInterface
{
    /**
     * Prepare and persist a replacement pending enrollment without changing
     * the active factor. If supplied, invoke the preparation callback exactly
     * once with the proposed enrollment before any persistent change. Failure
     * in that callback must preserve the previous pending enrollment. The
     * callback may stage output, but must not publish it or mutate enrollment
     * state. A failed operation's staged output must be discarded. Return only
     * an enrollment that remains unexpired at issuance completion. A failure
     * must not disable the active factor.
     *
     * @param (\Closure(TotpEnrollment): void)|null $prepare
     */
    public function beginEnrollment(
        UuidInterface $subjectId,
        string $label,
        string $issuer,
        #[\SensitiveParameter] ?\Closure $prepare = null,
    ): TotpEnrollment;

    public function confirmEnrollment(
        UuidInterface $subjectId,
        #[\SensitiveParameter]
        string $code,
    ): bool;

    public function verify(
        UuidInterface $subjectId,
        #[\SensitiveParameter]
        string $code,
    ): bool;

    public function find(UuidInterface $subjectId): ?TotpCredential;

    public function disable(UuidInterface $subjectId): void;
}
