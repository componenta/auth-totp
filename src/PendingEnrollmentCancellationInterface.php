<?php

declare(strict_types=1);

namespace Componenta\Auth\Totp;

use Componenta\Identity\UuidInterface;

interface PendingEnrollmentCancellationInterface
{
    /** Discard any pending enrollment while preserving the active factor and its replay counter. */
    public function cancelPendingEnrollment(UuidInterface $subjectId): void;
}
