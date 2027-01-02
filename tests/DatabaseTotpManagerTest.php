<?php

declare(strict_types=1);

namespace Componenta\Auth\Totp\Tests;

use Componenta\Auth\Totp\DatabaseTotpManager;
use Componenta\Auth\Totp\Tests\Support\SqliteDatabaseFixture;
use Componenta\Auth\Totp\TotpEnrollment;
use Componenta\Auth\Totp\TotpKeyring;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Cycle\Database\DatabaseInterface;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DatabaseTotpManagerTest extends TestCase
{
    public function testCancellingPendingEnrollmentIsScopedTransactionalAndPreservesTheActiveStep(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = self::manager($database, $clock);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $other = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $active = self::totp($manager->beginEnrollment($subject, 'User', 'App'), $clock);
        self::assertTrue($manager->confirmEnrollment($subject, $active->now()));
        $pending = self::totp($manager->beginEnrollment($subject, 'User', 'App'), $clock);
        $foreign = self::totp($manager->beginEnrollment($other, 'Other', 'App'), $clock);
        self::assertInstanceOf(\Componenta\Auth\Totp\PendingEnrollmentCancellationInterface::class, $manager);
        $database->begin();
        try {
            $manager->cancelPendingEnrollment($other);
        } finally {
            $database->rollback();
        }
        $manager->cancelPendingEnrollment($subject);
        $manager->cancelPendingEnrollment($subject);
        self::assertFalse($manager->confirmEnrollment($subject, $pending->now()));
        self::assertTrue($manager->confirmEnrollment($other, $foreign->now()));
        self::assertFalse($manager->verify($subject, $active->now()));
        $clock->advance('+30 seconds');
        self::assertTrue($manager->verify($subject, $active->now()));
    }

    public function testStrictTimingRejectsNeighbouringWindowsAtConstruction(): void
    {
        $database = $this->createStub(DatabaseInterface::class);
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $keys = new TotpKeyring('k1', ['k1' => str_repeat('k', 32)]);
        $this->expectException(\InvalidArgumentException::class);
        new DatabaseTotpManager($database, $clock, $keys, strictTiming: true);
    }

    public function testStrictTimingChecksPersistedPeriodsOnEnrollmentAndUse(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $keys = new TotpKeyring('k1', ['k1' => str_repeat('k', 32)]);
        $strict = new DatabaseTotpManager($database, $clock, $keys, window: 0, strictTiming: true);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        foreach ([15, 30, 31, 120] as $period) {
            $enrollment = $strict->beginEnrollment($subject, 'User', 'Componenta');
            $database->update('auth_totp_credentials')->values(['pending_period' => $period])->run();
            $otp = self::totp($enrollment, $clock)->withPeriod($period);
            $previous = $strict->find($subject);
            self::assertSame($period <= 30, $strict->confirmEnrollment($subject, $otp->now()));
            if ($period > 30) {
                self::assertEquals($previous, $strict->find($subject));
                self::assertTrue(self::manager($database, $clock)->confirmEnrollment($subject, $otp->now()));
            }
            self::assertSame($period, $strict->find($subject)?->period);
            self::assertFalse($strict->verify($subject, $otp->now()));
            $clock->advance("+$period seconds");
            self::assertSame($period <= 30, $strict->verify($subject, $otp->now()));
        }
    }

    public function testTableNameIsCheckedBeforeTheVerificationWindow(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $keys = new TotpKeyring('k1', ['k1' => str_repeat('k', 32)]);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('TOTP table name is invalid.');

        new DatabaseTotpManager($database, $clock, $keys, table: '2factors', window: -1);
    }

    public static function invalidConfiguration(): iterable
    {
        yield 'negative window' => [-1, 600, 'TOTP verification window must be between 0 and 2 steps.'];
        yield 'oversized window' => [3, 600, 'TOTP verification window must be between 0 and 2 steps.'];
        yield 'short enrollment lifetime' => [1, 59, 'TOTP enrollment TTL must be between 60 and 3600 seconds.'];
        yield 'long enrollment lifetime' => [1, 3601, 'TOTP enrollment TTL must be between 60 and 3600 seconds.'];
    }

    #[DataProvider('invalidConfiguration')]
    public function testRejectsOutOfRangeConfiguration(int $window, int $ttl, string $message): void
    {
        $database = $this->createStub(DatabaseInterface::class);
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $keys = new TotpKeyring('k1', ['k1' => str_repeat('k', 32)]);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);
        new DatabaseTotpManager($database, $clock, $keys, window: $window, enrollmentTtlSeconds: $ttl);
    }

    public function testUnknownAndPendingFactorsCannotBeVerified(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = self::manager($database, $clock);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $other = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $enrollment = $manager->beginEnrollment($subject, 'User', 'Componenta');
        $code = self::totp($enrollment, $clock)->now();

        self::assertFalse($manager->confirmEnrollment($other, $code));
        self::assertFalse($manager->verify($other, $code));
        self::assertFalse($manager->verify($subject, $code));
        self::assertTrue($manager->confirmEnrollment($subject, $code));
    }

    public function testEnrollmentStoresOnlyEncryptedSecretAndRequiresConfirmation(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = self::manager($database, $clock);
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );

        $enrollment = $manager->beginEnrollment(
            $subject,
            'user@example.com',
            'Componenta',
        );
        $row = $database->select()
            ->from('auth_totp_credentials')
            ->where('subject_uuid', $subject->toString())
            ->run()
            ->fetch();

        self::assertIsArray($row);
        $serialized = json_encode($row, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($enrollment->secret, $serialized);
        self::assertNull($manager->find($subject));

        $otp = self::totp($enrollment, $clock);

        self::assertTrue(
            $manager->confirmEnrollment($subject, $otp->now()),
        );
        self::assertNotNull($manager->find($subject));
    }

    public function testPendingEnrollmentExpiresWithoutDisablingActiveCredential(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = self::manager($database, $clock);
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $activeEnrollment = $manager->beginEnrollment(
            $subject,
            'user@example.com',
            'Componenta',
        );
        $activeOtp = self::totp($activeEnrollment, $clock);

        self::assertTrue(
            $manager->confirmEnrollment($subject, $activeOtp->now()),
        );
        self::assertNotNull($manager->find($subject));

        $pending = $manager->beginEnrollment(
            $subject,
            'user@example.com',
            'Componenta',
        );
        $pendingOtp = self::totp($pending, $clock);

        $clock->advance('+11 minutes');

        self::assertFalse(
            $manager->confirmEnrollment($subject, $pendingOtp->now()),
        );
        self::assertNotNull($manager->find($subject));

        $row = $database->select('pending_ciphertext')
            ->from('auth_totp_credentials')
            ->where('subject_uuid', $subject->toString())
            ->run()
            ->fetch();

        self::assertIsArray($row);
        self::assertNull($row['pending_ciphertext'] ?? null);
    }

    public function testActiveFactorDatesFollowTheConfirmedEnrollment(): void
    {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = self::manager(SqliteDatabaseFixture::create(), $clock);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $original = $manager->beginEnrollment($subject, 'user', 'Example');
        self::assertTrue($manager->confirmEnrollment($subject, self::totp($original, $clock)->now()));
        $initial = $manager->find($subject);
        self::assertNotNull($initial);

        $clock->advance('+1 day');
        $createdAt = $clock->now();
        $replacement = $manager->beginEnrollment($subject, 'user', 'Example');
        self::assertEquals($initial, $manager->find($subject));
        $clock->advance('+1 minute');
        $code = self::totp($replacement, $clock)->now();
        self::assertTrue($manager->confirmEnrollment($subject, $code));

        $current = $manager->find($subject);
        self::assertNotNull($current);
        self::assertEquals($createdAt, $current->createdAt);
        self::assertEquals($clock->now(), $current->enabledAt);
    }

    public function testAcceptedTimeStepCannotBeReplayed(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = self::manager($database, $clock);
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $enrollment = $manager->beginEnrollment(
            $subject,
            'user@example.com',
            'Componenta',
        );
        $otp = self::totp($enrollment, $clock);

        self::assertTrue(
            $manager->confirmEnrollment($subject, $otp->now()),
        );

        $clock->advance('+30 seconds');
        $code = $otp->now();

        self::assertTrue($manager->verify($subject, $code));
        self::assertFalse($manager->verify($subject, $code));
    }

    private static function totp(TotpEnrollment $enrollment, FrozenClock $clock): TOTP
    {
        if ($enrollment->secret === '') {
            self::fail('An enrollment must include a usable TOTP secret.');
        }

        return TOTP::createFromSecret($enrollment->secret, $clock)
            ->withDigits(6)
            ->withPeriod(30)
            ->withDigest('sha1');
    }

    private static function manager(
        \Cycle\Database\DatabaseInterface $database,
        FrozenClock $clock,
    ): DatabaseTotpManager {
        return new DatabaseTotpManager(
            $database,
            $clock,
            new TotpKeyring(
                'k1',
                ['k1' => str_repeat('k', 32)],
            ),
        );
    }

    private static function requireSqlite(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }
}
