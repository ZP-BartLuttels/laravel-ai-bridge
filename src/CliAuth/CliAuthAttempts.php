<?php

declare(strict_types=1);

namespace Tetrix\AiBridge\CliAuth;

use Tetrix\AiBridge\Events\MachineCliAuthFinished;
use Tetrix\AiBridge\Models\Connection;
use Tetrix\AiBridge\Support\BridgeLog;

/**
 * The sign-in attempts of the serve process: at most one per connection, kept in memory only
 * (PROTOCOL.md, "Signing in the CLI"). A restart of the serve process forgets them; the bridge
 * then still answers its running attempt, and that answer is ignored.
 *
 * States: `waiting_link` (sent, no link yet), `waiting_code` (the link is out), `checking` (the
 * code went in), `done` and `failed` (with `reason`). The link is held only while the state is
 * `waiting_code`; the code is never held at all. Every attempt that ends, for whatever reason,
 * fires MachineCliAuthFinished once, except one of a connection that has no row (logged only).
 */
class CliAuthAttempts
{
    public const PROVIDERS = ['claude'];

    /** `login`: the CLI's own sign-in. `token`: the sign-in for a year (cli_auth revision 2). */
    public const METHODS = ['login', 'token'];

    public const REASONS = ['wrong_code', 'expired', 'cancelled', 'already_running', 'not_supported', 'environment_key', 'save_failed', 'failed', 'offline'];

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
     * Begin an attempt, or null when one is already running for this connection. A sign-out ends
     * a sign-in that still waits for its link or code, as the bridge does. `$connectionId` is the
     * ai_bridge_connections id, for MachineCliAuthFinished.
     *
     * @return array<string, mixed>|null
     */
    public function begin(string $userId, string $provider, string $method = 'login', string $operation = 'sign_in', ?int $connectionId = null): ?array
    {
        if ($operation === 'sign_out' && $this->hasWaitingSignIn($userId)) {
            $this->finish($userId, 'cancelled');
        }

        $current = $this->current($userId);
        if ($current !== null && self::isRunningState($current['state'])) {
            return null;
        }

        return $this->attempts[$userId] = [
            'attempt' => 'cla-'.bin2hex(random_bytes(8)),
            'provider' => $provider,
            'connection_id' => $connectionId,
            'method' => $operation === 'sign_out' ? null : $method,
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

    /** Whether a sign-in of this connection still waits for its link or its code. */
    public function hasWaitingSignIn(string $userId): bool
    {
        return in_array($this->current($userId)['state'] ?? null, ['waiting_link', 'waiting_code'], true);
    }

    /**
     * End every running attempt whose time is up or whose machine is gone, for the attempts
     * nobody reads the state of.
     *
     * @param  callable(string): bool  $canReach
     */
    public function sweep(callable $canReach): void
    {
        foreach (array_keys($this->attempts) as $key) {
            // PHP turns a numeric string key into an int.
            $userId = (string) $key;
            $attempt = $this->current($userId);
            if ($attempt !== null && self::isRunningState($attempt['state']) && ! $canReach($userId)) {
                $this->finish($userId, 'offline');
            }
        }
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
     * Mark a running attempt failed; one that already ended stays as it is.
     *
     * @return array<string, mixed>|null
     */
    public function finish(string $userId, string $reason): ?array
    {
        return $this->end($userId, 'failed', in_array($reason, self::REASONS, true) ? $reason : 'failed');
    }

    /** @return array<string, mixed>|null */
    private function end(string $userId, string $state, ?string $reason): ?array
    {
        $attempt = $this->attempts[$userId] ?? null;
        if ($attempt === null || ! self::isRunningState($attempt['state'])) {
            return $attempt;
        }

        $attempt = $this->attempts[$userId] = array_merge($attempt, [
            'state' => $state,
            'reason' => $reason,
            'authorization_url' => null,
            'finished_at' => $this->now(),
        ]);
        $this->announce($userId, $attempt);

        return $attempt;
    }

    /**
     * Fire MachineCliAuthFinished. Runs in the event loop, so nothing may escape.
     *
     * @param  array<string, mixed>  $attempt
     */
    private function announce(string $userId, array $attempt): void
    {
        try {
            $connectionId = $attempt['connection_id'] ?? Connection::query()->where('connection_key', $userId)->value('id');
            if (! is_numeric($connectionId)) {
                BridgeLog::warning('a CLI sign-in ended for a connection without a row, so no event was fired', ['attempt' => $attempt['attempt']]);

                return;
            }

            MachineCliAuthFinished::dispatch((int) $connectionId, $attempt['provider'], $attempt['attempt'], $attempt['operation'], $attempt['method'], $attempt['state'], $attempt['reason']);
        } catch (\Throwable $e) {
            BridgeLog::warning('could not announce the end of a CLI sign-in, or a MachineCliAuthFinished listener failed', ['attempt' => $attempt['attempt'], 'error' => $e::class]);
        }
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
        $attempt = $this->current($userId);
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
        $attempt = $this->current($userId);
        if ($attempt === null || ($message['attempt'] ?? null) !== $attempt['attempt']) {
            return;
        }

        if (($message['ok'] ?? null) === true) {
            $this->end($userId, 'done', null);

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
            'method' => $attempt['method'],
            'operation' => $attempt['operation'],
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
