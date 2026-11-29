<?php

declare(strict_types=1);

namespace Componenta\Auth\Totp;

use Componenta\Identity\UuidInterface;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\Query\OnConflict;
use DateTimeImmutable;
use DateTimeZone;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;

final readonly class DatabaseTotpManager implements TotpManagerInterface
{
    private const int DEFAULT_DIGITS = 6;
    private const int DEFAULT_PERIOD = 30;
    private const string DEFAULT_DIGEST = 'sha1';
    private const int SECRET_BYTES = 32;
    private const string DATE_FORMAT = 'Y-m-d H:i:s.u';

    public function __construct(
        private DatabaseInterface $database,
        private ClockInterface $clock,
        private TotpKeyring $keyring,
        private string $table = 'auth_totp_credentials',
        private int $window = 1,
        private int $enrollmentTtlSeconds = 600,
    ) {
        if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]*\z/D', $this->table) !== 1) {
            throw new \InvalidArgumentException(
                'TOTP table name is invalid.',
            );
        }

        if ($this->window < 0 || $this->window > 2) {
            throw new \InvalidArgumentException(
                'TOTP verification window must be between 0 and 2 steps.',
            );
        }

        if (
            $this->enrollmentTtlSeconds < 60
            || $this->enrollmentTtlSeconds > 3600
        ) {
            throw new \InvalidArgumentException(
                'TOTP enrollment TTL must be between 60 and 3600 seconds.',
            );
        }
    }

    #[\Override]
    public function beginEnrollment(
        UuidInterface $subjectId,
        string $label,
        string $issuer,
        #[\SensitiveParameter] ?\Closure $prepare = null,
    ): TotpEnrollment {
        self::assertLabel($label, 'TOTP label');
        self::assertLabel($issuer, 'TOTP issuer');

        /** @var non-empty-string $label */
        /** @var non-empty-string $issuer */
        $otp = TOTP::generate($this->clock, self::SECRET_BYTES)
            ->withDigits(self::DEFAULT_DIGITS)
            ->withPeriod(self::DEFAULT_PERIOD)
            ->withDigest(self::DEFAULT_DIGEST)
            ->withLabel($label)
            ->withIssuer($issuer);
        $secret = $otp->getSecret();
        // OTPHP also validates the label/issuer combination while building the
        // URI. Finish that validation before replacing any pending enrollment.
        $provisioningUri = $otp->getProvisioningUri();
        $encrypted = $this->keyring->encrypt(
            $secret,
            $subjectId->toString(),
        );
        $enrollment = new TotpEnrollment(
            secret: $secret,
            provisioningUri: $provisioningUri,
        );
        if ($prepare !== null) {
            $prepare($enrollment);
        }
        $startedAt = $this->now();
        $expiresAt = $startedAt->modify(sprintf('+%d seconds', $this->enrollmentTtlSeconds));
        $now = $this->format($startedAt);

        $this->database->transaction(function () use ($subjectId, $encrypted, $now, $expiresAt): void {
            $this->database->insert($this->table)->values([
                'subject_uuid' => $subjectId->toString(),
                'pending_key_id' => $encrypted['keyId'],
                'pending_nonce' => $encrypted['nonce'],
                'pending_ciphertext' => $encrypted['ciphertext'],
                'pending_digits' => self::DEFAULT_DIGITS,
                'pending_period' => self::DEFAULT_PERIOD,
                'pending_digest' => self::DEFAULT_DIGEST,
                'pending_created_at' => $now,
                'created_at' => $now,
            ])->onConflict(
                OnConflict::target('subject_uuid')->doUpdate([
                    'pending_key_id',
                    'pending_nonce',
                    'pending_ciphertext',
                    'pending_digits',
                    'pending_period',
                    'pending_digest',
                    'pending_created_at',
                ]),
            )->run();

            if ($expiresAt <= $this->now()) {
                throw new \RuntimeException('TOTP enrollment expired before issuance completed.');
            }
        });

        try {
            if ($expiresAt <= $this->now()) {
                throw new \RuntimeException('TOTP enrollment expired before issuance completed.');
            }
        } catch (\Throwable $exception) {
            // Do not restore older pending state after commit, remove a newer
            // pending secret, or disable an already active factor.
            $this->clearPending($subjectId->toString(), $encrypted['ciphertext']);
            throw $exception;
        }

        return $enrollment;
    }

    #[\Override]
    public function confirmEnrollment(
        UuidInterface $subjectId,
        #[\SensitiveParameter]
        string $code,
    ): bool {
        if (!self::validCodeShape($code)) {
            return false;
        }

        $this->database->begin();
        $committed = false;

        try {
            $row = $this->row($subjectId);

            if (
                $row === null
                || ($row['pending_ciphertext'] ?? null) === null
            ) {
                return false;
            }

            $credential = $this->hydrateCredential($subjectId, $row, pending: true);
            $subject = $subjectId->toString();
            $pendingCiphertext = self::stringValue(
                $row,
                'pending_ciphertext',
            );
            $pendingExpiresAt = $credential->createdAt->modify(
                sprintf('+%d seconds', $this->enrollmentTtlSeconds),
            );
            $now = $this->now();

            if ($pendingExpiresAt <= $now) {
                $this->clearPending($subject, $pendingCiphertext);
                $this->database->commit();
                $committed = true;

                return false;
            }

            $digits = $credential->digits;
            $period = $credential->period;
            $digest = $credential->digest;

            if (!self::validCode($code, $digits)) {
                return false;
            }

            $secret = $this->keyring->decrypt(
                self::stringValue($row, 'pending_key_id'),
                self::stringValue($row, 'pending_nonce'),
                self::stringValue($row, 'pending_ciphertext'),
                $subject,
            );

            try {
                $step = $this->matchingStep(
                    $secret,
                    $digits,
                    $period,
                    $digest,
                    $code,
                    null,
                );
            } finally {
                sodium_memzero($secret);
            }

            if ($step === null) {
                return false;
            }

            $formattedNow = $this->format($now);
            $affected = $this->database->update($this->table)
                ->where('subject_uuid', $subject)
                ->where('pending_ciphertext', $pendingCiphertext)
                ->values([
                    'active_key_id' => self::stringValue(
                        $row,
                        'pending_key_id',
                    ),
                    'active_nonce' => self::stringValue(
                        $row,
                        'pending_nonce',
                    ),
                    'active_ciphertext' => $pendingCiphertext,
                    'active_digits' => $digits,
                    'active_period' => $period,
                    'active_digest' => $digest,
                    'enabled_at' => $formattedNow,
                    'last_used_step' => $step,
                    'pending_key_id' => null,
                    'pending_nonce' => null,
                    'pending_ciphertext' => null,
                    'pending_digits' => null,
                    'pending_period' => null,
                    'pending_digest' => null,
                    'pending_created_at' => null,
                ])
                ->run();

            if ($affected !== 1) {
                return false;
            }

            $completedAt = $this->now();

            // A delayed write must not activate an expired enrollment or step.
            // Rollback also preserves any previously active factor.
            if (
                $pendingExpiresAt <= $completedAt
                || !$this->isCurrentStep($step, $period, $completedAt)
            ) {
                return false;
            }

            $this->database->commit();
            $committed = true;

            return true;
        } finally {
            if (!$committed) {
                $this->database->rollback();
            }
        }
    }

    #[\Override]
    public function verify(
        UuidInterface $subjectId,
        #[\SensitiveParameter]
        string $code,
    ): bool {
        if (!self::validCodeShape($code)) {
            return false;
        }

        /** @var array{step: int, period: int}|null $verified */
        $verified = $this->database->transaction(function () use (
            $subjectId,
            $code,
        ): ?array {
            $row = $this->row($subjectId);

            if (
                $row === null
                || ($row['active_ciphertext'] ?? null) === null
                || ($row['enabled_at'] ?? null) === null
            ) {
                return null;
            }

            $credential = $this->hydrateCredential($subjectId, $row);
            $subject = $subjectId->toString();
            $digits = $credential->digits;
            $period = $credential->period;
            $digest = $credential->digest;

            if (!self::validCode($code, $digits)) {
                return null;
            }

            $lastUsedStep = $credential->lastUsedStep;
            $secret = $this->keyring->decrypt(
                self::stringValue($row, 'active_key_id'),
                self::stringValue($row, 'active_nonce'),
                self::stringValue($row, 'active_ciphertext'),
                $subject,
            );

            try {
                $step = $this->matchingStep(
                    $secret,
                    $digits,
                    $period,
                    $digest,
                    $code,
                    $lastUsedStep,
                );
            } finally {
                sodium_memzero($secret);
            }

            if ($step === null) {
                return null;
            }

            $update = $this->database->update($this->table)
                ->where('subject_uuid', $subject)
                ->where('enabled_at', '!=', null)
                // A replacement factor may reuse the same time-step counter.
                ->where('active_ciphertext', self::stringValue($row, 'active_ciphertext'))
                ->where('active_key_id', self::stringValue($row, 'active_key_id'))
                ->where('active_nonce', self::stringValue($row, 'active_nonce'));

            if ($lastUsedStep === null) {
                $update->where('last_used_step', null);
            } else {
                $update->where('last_used_step', $lastUsedStep);
            }

            $affected = $update
                ->values(['last_used_step' => $step])
                ->run();

            return $affected === 1 ? ['step' => $step, 'period' => $period] : null;
        });

        // Claim completion includes COMMIT; an expired step remains consumed.
        return $verified !== null && $this->isCurrentStep(
            $verified['step'],
            $verified['period'],
            $this->now(),
        );
    }

    #[\Override]
    public function find(UuidInterface $subjectId): ?TotpCredential
    {
        $row = $this->row($subjectId);

        if (
            $row === null
            || ($row['active_ciphertext'] ?? null) === null
            || ($row['enabled_at'] ?? null) === null
        ) {
            return null;
        }

        return $this->hydrateCredential($subjectId, $row);
    }

    #[\Override]
    public function disable(UuidInterface $subjectId): void
    {
        $this->database->delete($this->table)
            ->where('subject_uuid', $subjectId->toString())
            ->run();
    }

    private function clearPending(
        string $subjectId,
        #[\SensitiveParameter]
        string $pendingCiphertext,
    ): void {
        $this->database->update($this->table)
            ->where('subject_uuid', $subjectId)
            ->where('pending_ciphertext', $pendingCiphertext)
            ->values([
                'pending_key_id' => null,
                'pending_nonce' => null,
                'pending_ciphertext' => null,
                'pending_digits' => null,
                'pending_period' => null,
                'pending_digest' => null,
                'pending_created_at' => null,
            ])
            ->run();
    }

    private function isCurrentStep(int $step, int $period, DateTimeImmutable $now): bool
    {
        $currentStep = intdiv($now->getTimestamp(), $period);

        return $step >= $currentStep - $this->window
            && $step <= $currentStep + $this->window;
    }

    private function matchingStep(
        #[\SensitiveParameter]
        string $secret,
        int $digits,
        int $period,
        string $digest,
        #[\SensitiveParameter]
        string $code,
        ?int $lastUsedStep,
    ): ?int {
        /** @var non-empty-string $secret */
        /** @var non-empty-string $digest */
        /** @var non-empty-string $code */
        $otp = TOTP::createFromSecret($secret, $this->clock)
            ->withDigits($digits)
            ->withPeriod($period)
            ->withDigest($digest);
        $currentStep = intdiv(
            $this->clock->now()->getTimestamp(),
            $period,
        );

        for ($offset = -$this->window; $offset <= $this->window; ++$offset) {
            $step = $currentStep + $offset;

            if (
                $step < 0
                || ($lastUsedStep !== null && $step <= $lastUsedStep)
            ) {
                continue;
            }

            $timestamp = $step * $period;
            /** @var int<0, max> $timestamp */
            if ($otp->verify($code, $timestamp, 0)) {
                return $step;
            }
        }

        return null;
    }

    /** @return array<array-key, mixed>|null */
    private function row(UuidInterface $subjectId): ?array
    {
        $row = $this->database->select()->withDriver(
            $this->database->getDriver(DatabaseInterface::WRITE),
            $this->database->getPrefix(),
        )
            ->from($this->table)
            ->where('subject_uuid', $subjectId->toString())
            ->run()
            ->fetch();

        return is_array($row) ? $row : null;
    }

    /** @param array<array-key, mixed> $row */
    private function hydrateCredential(
        UuidInterface $subjectId,
        array $row,
        bool $pending = false,
    ): TotpCredential {
        $prefix = $pending ? 'pending_' : 'active_';

        // Reads and proof acceptance share the model's persisted-state rules.
        return new TotpCredential(
            subjectId: $subjectId,
            digits: self::intValue($row, $prefix . 'digits'),
            period: self::intValue($row, $prefix . 'period'),
            digest: self::stringValue($row, $prefix . 'digest'),
            createdAt: $this->date(self::stringValue(
                $row,
                $pending ? 'pending_created_at' : 'created_at',
            )),
            enabledAt: $pending
                ? null
                : $this->date(self::stringValue($row, 'enabled_at')),
            lastUsedStep: $pending
                ? null
                : self::nullableIntValue($row, 'last_used_step'),
        );
    }

    private function now(): DateTimeImmutable
    {
        return $this->clock->now()->setTimezone(new DateTimeZone('UTC'));
    }

    private function format(DateTimeImmutable $date): string
    {
        return $date->setTimezone(new DateTimeZone('UTC'))
            ->format(self::DATE_FORMAT);
    }

    private function date(string $value): DateTimeImmutable
    {
        $timezone = new DateTimeZone('UTC');

        foreach (['!Y-m-d H:i:s.u', '!Y-m-d H:i:s'] as $format) {
            $date = DateTimeImmutable::createFromFormat(
                $format,
                $value,
                $timezone,
            );

            if ($date instanceof DateTimeImmutable && DateTimeImmutable::getLastErrors() === false) {
                return $date;
            }
        }

        throw new \UnexpectedValueException(
            'Persisted TOTP timestamp is invalid.',
        );
    }

    private static function validCodeShape(string $code): bool
    {
        return preg_match('/\A[0-9]{6,8}\z/D', $code) === 1;
    }

    private static function validCode(string $code, int $digits): bool
    {
        return strlen($code) === $digits
            && preg_match('/\A[0-9]+\z/D', $code) === 1;
    }

    private static function assertLabel(string $value, string $name): void
    {
        if (
            $value === ''
            || strlen($value) > 320
            || preg_match('/[\x00-\x1F\x7F]/', $value) === 1
        ) {
            throw new \InvalidArgumentException($name . ' is invalid.');
        }
    }

    /** @param array<array-key, mixed> $row */
    private static function stringValue(array $row, string $key): string
    {
        $value = $row[$key] ?? null;

        if (!is_string($value) && !is_int($value)) {
            throw new \UnexpectedValueException(
                sprintf('Database column "%s" is invalid.', $key),
            );
        }

        return (string) $value;
    }

    /** @param array<array-key, mixed> $row */
    private static function intValue(array $row, string $key): int
    {
        $value = $row[$key] ?? null;

        if (!is_int($value) && !(is_string($value) && ctype_digit($value))) {
            throw new \UnexpectedValueException(
                sprintf('Database column "%s" must be an integer.', $key),
            );
        }

        return (int) $value;
    }

    /** @param array<array-key, mixed> $row */
    private static function nullableIntValue(
        array $row,
        string $key,
    ): ?int {
        return ($row[$key] ?? null) === null
            ? null
            : self::intValue($row, $key);
    }
}
