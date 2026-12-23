<?php

declare(strict_types=1);

namespace Tetrix\AiBridge\CliAuth;

/**
 * The sign-in attempts of the serve process: at most one per connection, kept in memory only
 * (PROTOCOL.md, "Signing in the CLI"). A restart of the serve process forgets them; the bridge
 * then still answers its running attempt, and that answer is ignored.
 *
 * States: `waiting_link` (sent, no link yet), `waiting_code` (the link is out), `checking` (the
 * code went in), `done` and `failed` (with `reason`). The link is held only while the state is
 * `waiting_code`; the code is never held at all.
 */
class CliAuthAttempts
{
    public const PROVIDERS = ['claude'];

    /** `login`: the CLI's own sign-in. `token`: the sign-in for a year (cli_auth revision 2). */
    public const METHODS = ['login', 'token'];

    public const REASONS = ['wrong_code', 'expired', 'cancelled', 'already_running', 'not_supported', 'environment_key', 'failed', 'offline'];

    /** Seconds the bridge may take to report the CLI's link before the attempt counts as failed. */
    public const LINK_TIMEOUT = 60;

    /** Seconds an attempt may wait for a code: the bridge stops it after 10 minutes too. */
    public const ATTEMPT_TIMEOUT = 600;

    /** Seconds the bridge may take to answer a code or a sign-out: its own limit is 90 plus its checks. */
    public const CHECK_TIMEOUT = 150;

    /** @var array<string, array<string, mixed>> */
    private array $attempts = [];

    /** @var (callable(): int)|null */
    private $clock;

    public function __construct(?callable $clock = null)
    {
        $this->clock = $clock;
    }

    public static function isRunningState(string $state): bool
    {
        return in_array($state, ['waiting_link', 'waiting_code', 'checking'], true);
    }

    /**
     * Begin an attempt, or null when one is already running for this connection.
     *
     * @return array<string, mixed>|null
     */
    public function begin(string $userId, string $provider, string $method = 'login', string $operation = 'sign_in'): ?array
    {
        $current = $this->current($userId);
        if ($current !== null && self::isRunningState($current['state'])) {
            return null;
        }

        return $this->attempts[$userId] = [
            'attempt' => 'cla-'.bin2hex(random_bytes(8)),
            'provider' => $provider,
            'method' => $method,
            'operation' => $operation,
            'state' => $operation === 'sign_out' ? 'checking' : 'waiting_link',
            'reason' => null,
            'authorization_url' => null,
            'expires_at' => null,
            'started_at' => $this->now(),
            'checking_since' => $operation === 'sign_out' ? $this->now() : null,
            'finished_at' => null,
        ];
    }

    /**
     * The attempt as it stands now, with the time limits applied.
     *
     * @return array<string, mixed>|null
     */
    public function current(string $userId): ?array
    {
        $attempt = $this->attempts[$userId] ?? null;
        if ($attempt === null) {
            return null;
        }

        if (self::isRunningState($attempt['state'])) {
            $age = $this->now() - $attempt['started_at'];
            if ($attempt['state'] === 'checking') {
                if ($this->now() - $attempt['checking_since'] > self::CHECK_TIMEOUT) {
                    $attempt = $this->finish($userId, 'failed');
                }
            } elseif ($attempt['state'] === 'waiting_link' && $age > self::LINK_TIMEOUT) {
                $attempt = $this->finish($userId, 'failed');
            } elseif ($age > self::ATTEMPT_TIMEOUT + 15) {
                $attempt = $this->finish($userId, 'expired');
            }
        }

        return $attempt;
    }

    /**
     * Mark the attempt failed for a reason decided here (`cancelled`, `offline`, `failed`).
     *
     * @return array<string, mixed>|null
     */
    public function finish(string $userId, string $reason): ?array
    {
        if (! isset($this->attempts[$userId])) {
            return null;
        }

        $this->attempts[$userId] = array_merge($this->attempts[$userId], [
            'state' => 'failed',
            'reason' => in_array($reason, self::REASONS, true) ? $reason : 'failed',
            'authorization_url' => null,
            'finished_at' => $this->now(),
        ]);

        return $this->attempts[$userId];
    }

    /** The code went to the bridge: the attempt waits for its answer. */
    public function codeSent(string $userId): void
    {
        if (isset($this->attempts[$userId])) {
            $this->attempts[$userId]['state'] = 'checking';
            $this->attempts[$userId]['checking_since'] = $this->now();
            $this->attempts[$userId]['authorization_url'] = null;
        }
    }

    /**
     * A `cli_auth_required` from the bridge.
     *
     * @param  array<string, mixed>  $message
     */
    public function required(string $userId, array $message): void
    {
        $attempt = $this->attempts[$userId] ?? null;
        $url = $message['authorization_url'] ?? null;
        if ($attempt === null || ($message['attempt'] ?? null) !== $attempt['attempt'] || $attempt['state'] !== 'waiting_link') {
            return;
        }
        if (! is_string($url) || ! str_starts_with($url, 'https://') || strlen($url) > 4096) {
            $this->finish($userId, 'failed');

            return;
        }

        $expires = is_string($message['expires_at'] ?? null) ? strtotime($message['expires_at']) : false;
        $this->attempts[$userId] = array_merge($attempt, [
            'state' => 'waiting_code',
            'authorization_url' => $url,
            'expires_at' => $expires === false ? $attempt['started_at'] + self::ATTEMPT_TIMEOUT : $expires,
        ]);
    }

    /**
     * A `cli_auth_result` from the bridge.
     *
     * @param  array<string, mixed>  $message
     */
    public function result(string $userId, array $message): void
    {
        $attempt = $this->attempts[$userId] ?? null;
        if ($attempt === null || ($message['attempt'] ?? null) !== $attempt['attempt'] || ! self::isRunningState($attempt['state'])) {
            return;
        }

        if (($message['ok'] ?? null) === true) {
            $this->attempts[$userId] = array_merge($attempt, [
                'state' => 'done',
                'reason' => null,
                'authorization_url' => null,
                'finished_at' => $this->now(),
            ]);

            return;
        }

        $this->finish($userId, is_string($message['reason'] ?? null) ? $message['reason'] : 'failed');
    }

    /**
     * The attempt as the web process sees it: the link only while it waits for the code.
     *
     * @param  array<string, mixed>|null  $attempt
     * @return array<string, mixed>
     */
    public static function view(?array $attempt): array
    {
        if ($attempt === null) {
            return ['ok' => true, 'state' => 'none'];
        }

        return [
            'ok' => true,
            'attempt' => $attempt['attempt'],
            'provider' => $attempt['provider'],
            'method' => $attempt['method'] ?? 'login',
            'operation' => $attempt['operation'] ?? 'sign_in',
            'state' => $attempt['state'],
            'reason' => $attempt['reason'],
            'authorization_url' => $attempt['state'] === 'waiting_code' ? $attempt['authorization_url'] : null,
            'expires_at' => is_int($attempt['expires_at']) ? gmdate('Y-m-d\TH:i:s\Z', $attempt['expires_at']) : null,
        ];
    }

    private function now(): int
    {
        return $this->clock === null ? time() : ($this->clock)();
    }
}
