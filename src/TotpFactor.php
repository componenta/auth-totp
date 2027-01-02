<?php

declare(strict_types=1);

namespace Componenta\Auth\Totp;

use Closure;
use Componenta\Auth\AuthenticationResult;
use Componenta\Auth\ContextInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Identity\IdentityInterface;

final readonly class TotpFactor
{
    /** @param Closure(ContextInterface): ?string $readCode */
    public function __construct(private TotpManagerInterface $manager, private Closure $readCode) {}

    public function __invoke(
        IdentityInterface $actor,
        #[\SensitiveParameter] ContextInterface $context,
    ): AuthenticationResult {
        $code = ($this->readCode)($context);
        if (!is_string($code) || preg_match('/\A[0-9]{6,8}\z/D', $code) !== 1
            || !$this->manager->verify($actor->uuid, $code)
        ) {
            return new AuthenticationResult(new InvalidCredentials());
        }

        return new AuthenticationResult($actor, evidence: TotpEvidence::create());
    }
}
