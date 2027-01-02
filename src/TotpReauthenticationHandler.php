<?php

declare(strict_types=1);

namespace Componenta\Auth\Totp;

use Closure;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Http\DeniedResponseFactoryInterface;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Auth\Session\Http\AuthSessionGrantPublisher;
use Componenta\Auth\Session\Http\SessionReauthentication;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class TotpReauthenticationHandler implements
    RequestHandlerInterface
{
    private SessionReauthentication $reauthentication;

    public function __construct(
        private TotpManagerInterface $totp,
        AuthenticatedSessionIssuer $sessionIssuer,
        AuthSessionGrantPublisher $publisher,
        ResponseFactoryInterface $responses,
        ?DeniedResponseFactoryInterface $deniedResponses = null,
    ) {
        $this->reauthentication = new SessionReauthentication($sessionIssuer, $publisher, $responses, $deniedResponses);
    }

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        return $this->reauthentication->handle($request, $this->prepare(...));
    }

    /**
     * @param array<array-key, mixed> $body
     * @return (Closure(): (AuthenticationEvidence|null))|null
     */
    private function prepare(array $body, IdentityInterface $identity): ?Closure
    {
        $code = $body['code'] ?? null;
        if (!is_string($code)) {
            return null;
        }

        return fn (): ?AuthenticationEvidence => $this->totp->verify($identity->uuid, $code)
            ? TotpEvidence::create()
            : null;
    }
}
