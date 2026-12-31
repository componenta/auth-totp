<?php

declare(strict_types=1);

namespace Componenta\Auth\Totp\Tests;

use Componenta\Auth\AuthenticationAdmission;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\Session\AssuranceRequirement;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionRegistryInterface;
use Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfTokenManager;
use Componenta\Auth\Session\Http\FactorManagementGuard;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\UuidFactory;
use Componenta\Identity\UuidInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use Componenta\Auth\Totp\DatabaseTotpManager;
use Componenta\Auth\Totp\TotpKeyring;
use Componenta\Auth\Totp\TotpEnrollment;
use Componenta\Auth\Totp\TotpEnrollmentConfirmHandler;
use Componenta\Auth\Totp\TotpEnrollmentStartHandler;
use Componenta\Auth\Totp\TotpManagerInterface;
use Componenta\Auth\Totp\Tests\Support\SqliteDatabaseFixture;
use OTPHP\TOTP;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

final class EnrollmentAuthorizationTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function responseStreams(): iterable
    {
        foreach (['complete', 'partial', 'stalled', 'throwing', 'not-writable', 'header-failure'] as $mode) {
            yield $mode => [$mode];
        }
    }

    #[DataProvider('responseStreams')]
    public function testEnrollmentResponseIsCompleteOrFails(string $mode): void
    {
        [$gate, $request] = $this->context('allowed');
        $enrollment = new TotpEnrollment('synthetic-secret', 'otpauth://totp/Example?secret=synthetic');
        $totp = $this->createStub(TotpManagerInterface::class);
        $totp->method('beginEnrollment')->willReturnCallback(
            static function (UuidInterface $subject, string $label, string $issuer, ?\Closure $prepare) use ($enrollment): TotpEnrollment {
                self::assertInstanceOf(\Closure::class, $prepare);
                $prepare($enrollment);
                return $enrollment;
            },
        );
        $sink = new class {
            public string $body = '';
            public int $calls = 0;
        };
        $failure = new \RuntimeException('Synthetic enrollment response stream failed.');
        $stream = $this->createStub(StreamInterface::class);
        $stream->method('isWritable')->willReturn($mode !== 'not-writable');
        $stream->method('write')->willReturnCallback(
            static function (string $bytes) use ($mode, $sink, $failure): int {
                if (++$sink->calls > 1) {
                    if ($mode === 'stalled') {
                        return 0;
                    }
                    if ($mode === 'throwing') {
                        throw $failure;
                    }
                }
                $written = in_array($mode, ['complete', 'header-failure'], true) ? strlen($bytes) : min(7, strlen($bytes));
                $sink->body .= substr($bytes, 0, $written);

                return $written;
            },
        );
        $stream->method('__toString')->willReturnCallback(static fn(): string => $sink->body);
        $responses = $this->createStub(ResponseFactoryInterface::class);
        if ($mode === 'header-failure') {
            $staged = $this->createStub(ResponseInterface::class);
            $staged->method('getBody')->willReturn($stream);
            $staged->method('withHeader')->willReturnCallback(
                static function (string $name, mixed $value) use ($failure, $staged): ResponseInterface {
                    if ($name === 'Pragma') {
                        throw $failure;
                    }
                    return $staged;
                },
            );
            $responses->method('createResponse')->willReturn($staged);
        } else {
            $responses->method('createResponse')->willReturn(new Response(200, [], $stream));
        }
        $handler = new TotpEnrollmentStartHandler($totp, $responses, $gate, 'Example');
        $request = $request->withParsedBody(['label' => 'User']);

        if (!in_array($mode, ['complete', 'partial'], true)) {
            $observed = null;
            try {
                $handler->handle($request);
            } catch (\RuntimeException $exception) {
                $observed = $exception;
            }

            self::assertInstanceOf(\RuntimeException::class, $observed,
                'A truncated enrollment response must not be returned as success.');
            if ($mode === 'header-failure') {
                self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $observed);
                self::assertSame('Could not apply authentication response headers.', $observed->getMessage());
            } else {
                self::assertSame('Could not write a complete authentication response.', $observed->getMessage());
            }
            self::assertNull($observed->getPrevious());
            if ($mode === 'not-writable' || $mode === 'header-failure') {
                self::assertSame('', $sink->body);
            }

            return;
        }

        $response = $handler->handle($request);

        self::assertSame(200, $response->getStatusCode());
        self::assertJson((string) $response->getBody());
        self::assertSame([
            'secret' => 'synthetic-secret',
            'provisioning_uri' => 'otpauth://totp/Example?secret=synthetic',
        ], json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
    }

    #[DataProvider('requests')]
    public function testGateRunsBeforeFactorMutation(bool $start, string $case, int $status): void
    {
        [$gate, $request, $responses, $identity] = $this->context($case);
        $totp = $this->createMock(TotpManagerInterface::class);
        $method = $start ? 'beginEnrollment' : 'confirmEnrollment';
        $expectation = $totp->expects($case === 'allowed' ? self::once() : self::never())->method($method);
        if ($start) {
            $expectation->willReturnCallback(
                static function (UuidInterface $subject, string $label, string $issuer, ?\Closure $prepare): TotpEnrollment {
                    $enrollment = new TotpEnrollment('synthetic-secret', 'otpauth://totp/test');
                    self::assertInstanceOf(\Closure::class, $prepare);
                    $prepare($enrollment);
                    return $enrollment;
                },
            );
        } else {
            $expectation->willReturn(true);
        }
        $handler = $start ? new TotpEnrollmentStartHandler($totp, $responses, $gate, 'Example') : new TotpEnrollmentConfirmHandler($totp, $responses, $gate);
        $response = $handler->handle($request->withParsedBody(['label' => 'User', 'code' => '123456']));
        self::assertSame($status, $response->getStatusCode());
        self::assertStringContainsString('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public static function requests(): iterable
    {
        foreach ([true, false] as $start) {
            yield [$start, 'get', 405];
            yield [$start, 'no-csrf', 403];
            yield [$start, 'missing-origin', 403];
            yield [$start, 'stale', 403];
            yield [$start, 'allowed', $start ? 200 : 204];
        }
    }

    public static function invalidRequestBodies(): iterable
    {
        yield 'no parsed body' => [null];
        yield 'object instead of form fields' => [(object) ['label' => 'User', 'code' => '012345']];
        yield 'missing fields' => [[]];
        yield 'non-string fields' => [['label' => ['User'], 'code' => 12345]];
    }

    #[DataProvider('invalidRequestBodies')]
    public function testMalformedEnrollmentRequestNeverInvokesTheManager(array|object|null $body): void
    {
        [$gate, $request, $responses] = $this->context('allowed');
        $totp = $this->createMock(TotpManagerInterface::class);
        $totp->expects(self::never())->method('beginEnrollment');
        $totp->expects(self::never())->method('confirmEnrollment');
        $request = $request->withParsedBody($body);

        $started = (new TotpEnrollmentStartHandler($totp, $responses, $gate, 'Example'))->handle($request);
        $confirmed = (new TotpEnrollmentConfirmHandler($totp, $responses, $gate))->handle($request);

        self::assertSame(422, $started->getStatusCode());
        self::assertSame(400, $confirmed->getStatusCode());
        self::assertSame('no-store', $confirmed->getHeaderLine('Cache-Control'));
    }

    public function testWrongEnrollmentCodeKeepsTheResponseUncacheable(): void
    {
        [$gate, $request, $responses, $identity] = $this->context('allowed');
        $totp = $this->createMock(TotpManagerInterface::class);
        $totp->expects(self::once())->method('confirmEnrollment')->with($identity->uuid, '012345')->willReturn(false);
        $handler = new TotpEnrollmentConfirmHandler($totp, $responses, $gate);

        $response = $handler->handle($request->withParsedBody(['code' => '012345']));

        self::assertSame(400, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertFalse($response->hasHeader('Set-Cookie'));
    }

    public function testEnrollmentDoesNotExposeProvisioningDataThroughSerialization(): void
    {
        $enrollment = new TotpEnrollment('synthetic-secret', 'otpauth://totp/Example?secret=synthetic-secret');
        $redacted = ['secret' => '[REDACTED]', 'provisioningUri' => '[REDACTED]'];

        self::assertSame($redacted, $enrollment->__debugInfo());
        self::assertSame($redacted, json_decode(json_encode($enrollment, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR));
    }

    public function testEnrollmentValidationFailureReturnsAnUnprocessableResponse(): void
    {
        [$gate, $request, $responses] = $this->context('allowed');
        $totp = new DatabaseTotpManager(
            $this->createStub(\Cycle\Database\DatabaseInterface::class),
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
            new TotpKeyring('current', ['current' => str_repeat('k', 32)]),
        );
        $handler = new TotpEnrollmentStartHandler($totp, $responses, $gate, 'Example');

        $response = $handler->handle($request->withParsedBody([
            'label' => str_repeat('x', 321),
        ]));

        self::assertSame(422, $response->getStatusCode());
    }

    public function testUnexpectedEnrollmentFailureIsNotReportedAsInvalidInput(): void
    {
        [$gate, $request, $responses] = $this->context('allowed');
        $totp = $this->createStub(TotpManagerInterface::class);
        $totp->method('beginEnrollment')->willThrowException(
            new \RuntimeException('Storage is unavailable.'),
        );
        $handler = new TotpEnrollmentStartHandler($totp, $responses, $gate, 'Example');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Storage is unavailable.');

        $handler->handle($request->withParsedBody(['label' => 'User']));
    }

    /** @return iterable<string, array{string}> */
    public static function labelsWithIssuer(): iterable
    {
        yield 'literal separator' => ['Other:User'];
        yield 'encoded separator' => ['Other%3AUser'];
    }

    #[DataProvider('labelsWithIssuer')]
    public function testInvalidProvisioningLabelDoesNotReplacePendingEnrollment(string $label): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        [$gate, $request, $responses, $identity] = $this->context('allowed');
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $totp = new DatabaseTotpManager(
            SqliteDatabaseFixture::create(),
            $clock,
            new TotpKeyring('current', ['current' => str_repeat('k', 32)]),
        );
        $pending = $totp->beginEnrollment($identity->uuid, 'User', 'Example');
        $handler = new TotpEnrollmentStartHandler($totp, $responses, $gate, 'Example');

        $response = $handler->handle($request->withParsedBody(['label' => $label]));

        self::assertSame(422, $response->getStatusCode());
        $code = TOTP::createFromSecret($pending->secret, $clock)->now();
        self::assertTrue(
            $totp->confirmEnrollment($identity->uuid, $code),
            'Rejecting a new label must preserve the previously issued enrollment.',
        );
    }

    /** @return iterable<string, array{string}> */
    public static function failedEnrollmentResponses(): iterable
    {
        yield 'response factory' => ['factory'];
        yield 'response headers' => ['headers'];
        yield 'response body' => ['body'];
    }

    #[DataProvider('failedEnrollmentResponses')]
    public function testFailedResponsePreservesPendingEnrollment(string $stage): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        [$gate, $request, , $identity] = $this->context('allowed');
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $totp = new DatabaseTotpManager(
            SqliteDatabaseFixture::create(),
            $clock,
            new TotpKeyring('current', ['current' => str_repeat('k', 32)]),
        );
        $pending = $totp->beginEnrollment($identity->uuid, 'User', 'Example');
        $responses = $this->createStub(ResponseFactoryInterface::class);
        $failure = new \RuntimeException('Synthetic enrollment publication failed.');
        if ($stage === 'factory') {
            $responses->method('createResponse')->willThrowException($failure);
        } elseif ($stage === 'headers') {
            $response = $this->createStub(ResponseInterface::class);
            $response->method('withHeader')->willThrowException($failure);
            $responses->method('createResponse')->willReturn($response);
        } else {
            $stream = $this->createStub(StreamInterface::class);
            $stream->method('isWritable')->willReturn(true);
            $stream->method('write')->willReturn(0);
            $responses->method('createResponse')->willReturn(new Response(200, [], $stream));
        }
        $handler = new TotpEnrollmentStartHandler($totp, $responses, $gate, 'Example');

        try {
            $handler->handle($request->withParsedBody(['label' => 'Replacement']));
            self::fail('Failed enrollment response must not be returned.');
        } catch (\RuntimeException $observed) {
            if ($stage === 'factory') {
                self::assertSame($failure, $observed);
            } else {
                self::assertSame(
                    $stage === 'headers'
                        ? 'Could not apply authentication response headers.'
                        : 'Could not write a complete authentication response.',
                    $observed->getMessage(),
                );
                self::assertNull($observed->getPrevious());
            }
        }

        self::assertNull($totp->find($identity->uuid));
        self::assertTrue($totp->confirmEnrollment(
            $identity->uuid,
            TOTP::createFromSecret($pending->secret, $clock)->now(),
        ), 'An unsuccessful response must not replace the previously issued pending enrollment.');
    }

    /** @return iterable<string, array{string}> */
    public static function confirmationPreparationFailures(): iterable
    {
        yield 'response factory' => ['factory'];
        yield 'cache header' => ['Cache-Control'];
        yield 'pragma header' => ['Pragma'];
    }

    #[DataProvider('confirmationPreparationFailures')]
    public function testFailedConfirmationResponseLeavesFactorPendingAndRetryable(string $stage): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        [$gate, $request, $normalResponses, $identity] = $this->context('allowed');
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $totp = new DatabaseTotpManager(
            SqliteDatabaseFixture::create(),
            $clock,
            new TotpKeyring('current', ['current' => str_repeat('k', 32)]),
        );
        $pending = $totp->beginEnrollment($identity->uuid, 'User', 'Example');
        $request = $request->withParsedBody([
            'code' => TOTP::createFromSecret($pending->secret, $clock)->now(),
        ]);
        $failure = new \RuntimeException('Synthetic confirmation response failure.');
        $responses = $this->createMock(ResponseFactoryInterface::class);
        $factory = $responses->expects(self::once())->method('createResponse')->with(204);
        if ($stage === 'factory') {
            $factory->willThrowException($failure);
        } else {
            $staged = $this->createStub(ResponseInterface::class);
            $staged->method('withHeader')->willReturnCallback(
                static function (string $name, mixed $value) use ($stage, $staged, $failure): ResponseInterface {
                    if ($name === $stage) {
                        throw $failure;
                    }
                    return $staged;
                },
            );
            $factory->willReturn($staged);
        }

        try {
            (new TotpEnrollmentConfirmHandler($totp, $responses, $gate))->handle($request);
            self::fail('A failed response must not activate the factor.');
        } catch (\RuntimeException $observed) {
            if ($stage === 'factory') {
                self::assertSame($failure, $observed);
            } else {
                self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $observed);
                self::assertSame('Could not apply authentication response headers.', $observed->getMessage());
                self::assertNull($observed->getPrevious());
            }
        }

        self::assertNull($totp->find($identity->uuid));
        $retried = (new TotpEnrollmentConfirmHandler($totp, $normalResponses, $gate))->handle($request);
        self::assertSame(204, $retried->getStatusCode());
        self::assertSame('no-store', $retried->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $retried->getHeaderLine('Pragma'));
        self::assertNotNull($totp->find($identity->uuid));
    }

    private function context(string $case): array
    {
        $uuids = new UuidFactory();
        $identity = new readonly class($uuids->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $at = $clock->now()->modify($case === 'stale' ? '-600 seconds' : '-60 seconds');
        $session = new AuthSession($uuids->generate(), $identity->uuid, new AuthenticationEvidence(['password']), 1, $at, null, $at, $at->modify('+1 hour'), $at->modify('+8 hours'));
        $registry = $this->createStub(AuthSessionRegistryInterface::class);
        $registry->method('find')->willReturn($session);
        $provider = $this->createStub(IdentityProviderInterface::class);
        $provider->method('findByUuid')->willReturn($identity);
        $guard = $this->createStub(AuthenticationGuardInterface::class);
        $guard->method('check')->willReturn(null);
        $responses = new Psr17Factory();
        $key = str_repeat('k', 32);
        $gate = new FactorManagementGuard($registry, new AuthenticationAdmission($provider, $guard), new AssuranceRequirement(['password'], maxAge: 300), $clock, $responses, $key);
        $request = (new ServerRequest($case === 'get' ? 'GET' : 'POST', 'https://example.test/factors'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthSession::class, $session);
        if ($case !== 'missing-origin') {
            $request = $request->withHeader('Origin', 'https://example.test');
        }
        if ($case !== 'no-csrf') {
            $request = $request->withHeader('X-CSRF-Token', (new AuthSessionCsrfTokenManager($session, $key))->generate());
        }
        return [$gate, $request, $responses, $identity];
    }
}
