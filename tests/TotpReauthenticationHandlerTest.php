<?php

declare(strict_types=1);

namespace Componenta\Auth\Totp\Tests;

use Componenta\Auth\AuthenticationAdmission;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\Denied\UserDisabled;
use Componenta\Auth\Totp\TotpManagerInterface;
use Componenta\Auth\Totp\TotpReauthenticationHandler;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionGrant;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\AuthSessionPolicy;
use Componenta\Auth\Session\AuthSessionPolicyProviderInterface;
use Componenta\Auth\Session\Http\AuthSessionGrantPublisher;
use Componenta\Auth\Session\Http\SessionCookieTransport;
use Componenta\Auth\Session\RotationReason;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use DateTimeImmutable;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;

final class TotpReauthenticationHandlerTest extends TestCase
{
    public function testProtectedProfileSeparatesMissingSessionsFromInvalidProofs(): void
    {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $identity = new readonly class($subject) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $session = self::session($subject);
        $registry = $this->createStub(\Componenta\Auth\Session\AuthSessionRegistryInterface::class);
        $registry->method('find')->willReturn($session);
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::never())->method('rotate');
        $responses = new Psr17Factory();
        $handler = new TotpReauthenticationHandler(
            $this->createStub(TotpManagerInterface::class),
            new AuthenticatedSessionIssuer($sessions, $this->createStub(AuthSessionPolicyProviderInterface::class),
                new AuthenticationAdmission($this->createStub(IdentityProviderInterface::class),
                    $this->createStub(AuthenticationGuardInterface::class))),
            new AuthSessionGrantPublisher($sessions, new SessionCookieTransport(), $registry),
            $responses,
            new \Componenta\Auth\Session\Http\SessionDeniedResponseFactory(
                $responses, new \Componenta\Auth\Http\AuthenticationChallenge('Session'),
            ),
        );
        $request = (new ServerRequest('POST', '/'))->withParsedBody([]);
        self::assertSame('Session', $handler->handle($request)->getHeaderLine('WWW-Authenticate'));
        $denied = $handler->handle($request->withAttribute(AuthSession::class, $session)
            ->withAttribute(IdentityInterface::class, $identity));
        self::assertSame(403, $denied->getStatusCode());
        self::assertSame('{"error":"invalid_credentials"}', (string) $denied->getBody());
        self::assertFalse($denied->hasHeader('Set-Cookie'));
    }

    public function testAdditionalFactorKeepsLeadingZerosAndDoesNotAcceptMalformedCodes(): void
    {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $actor = new readonly class($subject) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $manager = $this->createMock(TotpManagerInterface::class);
        $manager->expects(self::once())->method('verify')->with($subject, '001234')->willReturn(true);
        $factor = new \Componenta\Auth\Totp\TotpFactor($manager, fn ($context) => $context->getAttribute('code'));
        foreach ([null, 123456, '12345', ' 001234', '123456789'] as $code) {
            self::assertNull($factor($actor, new \Componenta\Auth\Context(['code' => $code]))->evidence);
        }
        $result = $factor($actor, new \Componenta\Auth\Context(['code' => '001234']));
        self::assertSame($actor, $result->subject);
        self::assertSame(['totp'], $result->evidence->methods);
    }

    /** @return iterable<string, array{bool, bool, bool, int|null}> */
    public static function outcomes(): iterable
    {
        yield 'different session owner' => [false, false, false, 401];
        yield 'invalid proof' => [true, false, false, 401];
        yield 'final admission denied' => [true, true, false, 401];
        yield 'fresh proof admitted' => [true, true, true, 204];
        yield 'response unavailable before proof is spent' => [true, false, false, null];
    }

    #[DataProvider('outcomes')]
    public function testRequiresMatchingSubjectVerifiedProofAndAdmission(
        bool $sameOwner,
        bool $verified,
        bool $admitted,
        ?int $status,
    ): void {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $session = self::session($subject);
        $identity = new readonly class($sameOwner ? $subject : Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd')) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };

        $submitted = '123456';
        $factor = $this->createMock(TotpManagerInterface::class);
        $factor->expects(self::exactly((int) ($sameOwner && $status !== null)))->method('verify')
            ->with(self::identicalTo($subject), $submitted)
            ->willReturn($verified);
        $identities = $this->createMock(IdentityProviderInterface::class);
        $identities->expects(self::exactly((int) $verified))->method('findByUuid')
            ->with(self::identicalTo($subject))->willReturn($identity);
        $guard = $this->createMock(AuthenticationGuardInterface::class);
        $proof = static fn (AuthenticationEvidence $evidence): bool =>
            $evidence->methods === ['totp'] && $evidence->capabilities === ['possession'];
        $guard->expects(self::exactly((int) $verified))->method('check')
            ->with(self::identicalTo($identity), self::callback($proof))
            ->willReturn($admitted ? null : new UserDisabled($subject));

        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $policy = new AuthSessionPolicy(1800, 28800);
        $policies = $this->createStub(AuthSessionPolicyProviderInterface::class);
        $policies->method('for')->willReturn($policy);
        $credential = SessionCredential::fromBytes(str_repeat('g', 32));
        $newProof = new AuthenticationEvidence(['totp'], ['possession']);
        $grant = new AuthSessionGrant(self::session($subject, $newProof), $credential);
        $sessions->expects(self::exactly((int) $admitted))->method('rotate')
            ->with(self::identicalTo($session), self::callback($proof), RotationReason::Reauthentication, $policy)
            ->willReturn($grant);
        $sessions->method('isGrantCurrent')->willReturn(true);

        $responseFailure = null;
        $responses = new Psr17Factory();
        if ($status === null) {
            $responseFailure = new \RuntimeException('Could not allocate the response.');
            $responses = $this->createMock(ResponseFactoryInterface::class);
            $responses->expects(self::once())->method('createResponse')->with(204)
                ->willThrowException($responseFailure);
        }

        $handler = new TotpReauthenticationHandler(
            $factor,
            new AuthenticatedSessionIssuer($sessions, $policies, new AuthenticationAdmission($identities, $guard)),
            new AuthSessionGrantPublisher($sessions, new SessionCookieTransport()),
            $responses,
        );
        $request = (new ServerRequest('POST', 'https://example.test/reauthenticate'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthSession::class, $session)
            ->withParsedBody(['code' => $submitted]);

        if ($responseFailure !== null) {
            try {
                $handler->handle($request);
                self::fail('The response failure must be propagated.');
            } catch (\RuntimeException $exception) {
                self::assertSame($responseFailure, $exception);
            }

            return;
        }

        $response = $handler->handle($request);

        self::assertSame($status, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        if ($admitted) {
            self::assertStringContainsString('__Host-auth_session=' . $credential->toString(), $response->getHeaderLine('Set-Cookie'));
        } else {
            self::assertFalse($response->hasHeader('Set-Cookie'));
        }
    }

    public function testMissingOrNonStringCodeLeavesTheCurrentSessionAlone(): void
    {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $identity = new readonly class($subject) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $factor = $this->createMock(TotpManagerInterface::class);
        $factor->expects(self::never())->method('verify');
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::never())->method('rotate');
        $issuer = new AuthenticatedSessionIssuer(
            $sessions,
            $this->createStub(AuthSessionPolicyProviderInterface::class),
            new AuthenticationAdmission(
                $this->createStub(IdentityProviderInterface::class),
                $this->createStub(AuthenticationGuardInterface::class),
            ),
        );
        $handler = new TotpReauthenticationHandler(
            $factor,
            $issuer,
            new AuthSessionGrantPublisher($sessions, new SessionCookieTransport()),
            new Psr17Factory(),
        );
        $request = (new ServerRequest('POST', 'https://example.test/reauthenticate'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthSession::class, self::session($subject));

        foreach ([[], ['code' => 123456]] as $body) {
            $response = $handler->handle($request->withParsedBody($body));

            self::assertSame(401, $response->getStatusCode());
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
            self::assertFalse($response->hasHeader('Set-Cookie'));
        }
    }

    private static function session(UuidInterface $subject, ?AuthenticationEvidence $newProof = null): AuthSession
    {
        $now = new DateTimeImmutable('2030-01-01T00:00:00Z');

        $initial = new AuthenticationEvidence(['password']);

        return new AuthSession(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abe'),
            $subject,
            $newProof === null ? $initial : $initial->merge($newProof),
            $newProof === null ? 1 : 2,
            $now,
            $newProof === null ? null : $now,
            $now,
            $now->modify('+30 minutes'),
            $now->modify('+8 hours'),
            reauthenticationEvidence: $newProof,
        );
    }
}
