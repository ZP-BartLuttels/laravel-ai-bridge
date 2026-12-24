<?php

declare(strict_types=1);

namespace Tetrix\AiBridge\CliAuth;

use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Tetrix\AiBridge\Auth\TokenManager;
use Tetrix\AiBridge\Connections\ConnectionStatus;
use Tetrix\AiBridge\Events\MachineCliAuthAttempted;
use Tetrix\AiBridge\Models\Connection;
use Tetrix\AiBridge\Upstreams\UpstreamClient;

/**
 * The CLI's own sign-in on a person's machine, relayed through its bridge (PROTOCOL.md,
 * "Signing in the CLI"). Reached as `AiBridge::cliAuth()`.
 *
 * The bridge runs the CLI's sign-in command on the machine and reports the link the CLI printed;
 * the person opens it in their own browser, signs in at the CLI's vendor, and pastes the code
 * they are shown back here, which goes to the CLI unchanged. Nothing here signs anyone in, and
 * neither the link nor the code is logged or kept: the attempt lives in the serve process's
 * memory only, and the code is never stored at all.
 *
 * Only for a bridge whose hello carried `cli_auth`; any other answers `cli_auth_unsupported`.
 * One attempt per machine at a time (`already_running`); the bridge stops one after 10 minutes.
 *
 * Every method answers an array `{ok: bool, ...}` and never throws. state() carries `state`
 * (`none`, `waiting_link`, `waiting_code`, `checking`, `done`, `failed`), `attempt`, `reason`
 * (for `failed`: `wrong_code`, `expired`, `cancelled`, `already_running`, `not_supported`,
 * `environment_key`, `save_failed`, `failed`, `offline`), `authorization_url` (only in
 * `waiting_code`), `operation`, `method` (null for a sign-out) and `expires_at`.
 *
 * Every start, code, cancel and sign-out fires MachineCliAuthAttempted and writes one info log line
 * (operation, connection, provider, attempt, outcome), so a host can keep an audit trail of who
 * asked for what. How the attempt ended is MachineCliAuthFinished, fired in the serve process.
 *
 * Works from any process except the serve process itself, like AiBridge::secrets(). Takes a
 * Connection the caller already fetched through its own scope; authorising that is the
 * caller's job.
 */
class MachineCliAuth
{
    public function __construct(
        private readonly TokenManager $tokenManager,
        private readonly ConnectionStatus $status,
    ) {}

    /** Whether this connection's bridge is connected and announced `cli_auth`. */
    public function supported(Connection $connection): bool
    {
        $status = $this->status->for($connection);

        return $status['connected'] === true && in_array('cli_auth', $status['capabilities'], true);
    }

    /**
     * Whether this connection's bridge is connected and can run `$method`: `login` with
     * `cli_auth`, `token` (the sign-in for a year) with `cli_auth_token`, which a machine that
     * cannot run it (no pseudo-terminal) does not have, however new its bridge.
     */
    public function supportsMethod(Connection $connection, string $method): bool
    {
        $status = $this->status->for($connection);
        $needs = $method === 'login' ? 'cli_auth' : 'cli_auth_token';

        return $status['connected'] === true && in_array($needs, $status['capabilities'], true);
    }

    /** Whether this connection's bridge is connected and can sign the CLI out (cli_auth revision 2). */
    public function supportsSignOut(Connection $connection): bool
    {
        $status = $this->status->for($connection);

        return $status['connected'] === true && in_array('cli_auth_sign_out', $status['capabilities'], true);
    }

    /**
     * Start the CLI's sign-in, `login` (its own) or `token` (for a year). Answers at once with
     * `{ok, attempt, state: waiting_link}`; poll state() for the link. A `send_failed` names its
     * `attempt` too, the one MachineCliAuthFinished carries.
     *
     * @return array<string, mixed>
     */
    public function start(Connection $connection, string $provider = 'claude', string $method = 'login'): array
    {
        $started = microtime(true);
        $answer = $this->relay($connection, 'POST', '/api/cli-auth/start', ['provider' => $provider, 'method' => $method]);
        $this->audit($connection, 'start', $provider, is_string($answer['attempt'] ?? null) ? $answer['attempt'] : null, $answer, $started, $method);

        return $answer;
    }

    /**
     * Sign the CLI out on the machine: its key for a year and its own sign-in. Answers at once
     * with `{ok, attempt, state: checking}`; poll state() for `done` or `failed`. Ends a sign-in
     * that still waits for its link or code; `already_running` while a code is checked. A
     * `send_failed` names its `attempt` when there was one.
     *
     * @return array<string, mixed>
     */
    public function signOut(Connection $connection, string $provider = 'claude'): array
    {
        $started = microtime(true);
        $answer = $this->relay($connection, 'POST', '/api/cli-auth/sign-out', ['provider' => $provider]);
        $this->audit($connection, 'sign_out', $provider, is_string($answer['attempt'] ?? null) ? $answer['attempt'] : null, $answer, $started);

        return $answer;
    }

    /**
     * The attempt as it stands.
     *
     * @return array<string, mixed>
     */
    public function state(Connection $connection): array
    {
        return $this->relay($connection, 'GET', '/api/cli-auth/state', []);
    }

    /**
     * Hand the person's code to the running attempt. Answers `{ok, state: checking}`; poll
     * state() for `done` or `failed`.
     *
     * @return array<string, mixed>
     */
    public function code(Connection $connection, string $attempt, #[\SensitiveParameter] string $code, string $provider = 'claude'): array
    {
        $started = microtime(true);
        $answer = $this->relay($connection, 'POST', '/api/cli-auth/code', ['attempt' => $attempt, 'code' => $code]);
        if (is_string($answer['error'] ?? null) && trim($code) !== '') {
            $answer['error'] = str_replace(trim($code), '[code]', $answer['error']);
        }
        $this->audit($connection, 'code', $provider, $attempt, $answer, $started);

        return $answer;
    }

    /**
     * Stop the running sign-in, if any. A sign-out is not stopped. `send_failed` when the machine
     * could not be told: the sign-in then still runs, and can be cancelled again.
     *
     * @return array<string, mixed>
     */
    public function cancel(Connection $connection, ?string $attempt = null, string $provider = 'claude'): array
    {
        $started = microtime(true);
        $answer = $this->relay($connection, 'POST', '/api/cli-auth/cancel', array_filter(['attempt' => $attempt]));
        $this->audit($connection, 'cancel', $provider, $attempt, $answer, $started);

        return $answer;
    }

    /**
     * @param  array<string, mixed>  $answer
     */
    private function audit(Connection $connection, string $operation, string $provider, ?string $attempt, array $answer, float $started, ?string $method = null): void
    {
        $outcome = ($answer['ok'] ?? false) === true ? 'ok' : (is_string($answer['code'] ?? null) ? $answer['code'] : 'failed');
        $userId = self::authUserId();
        $durationMs = (int) round((microtime(true) - $started) * 1000);
        $attempt = $attempt === null ? null : mb_substr($attempt, 0, 128);

        try {
            Log::info('AI Bridge: CLI sign-in '.$operation, [
                'operation' => $operation,
                'connection_id' => $connection->id,
                'user_id' => $userId,
                'provider' => $provider,
                'method' => $method,
                'attempt' => $attempt,
                'outcome' => $outcome,
                'duration_ms' => $durationMs,
            ]);
        } catch (\Throwable) {
            // A failing log handler is not the caller's problem.
        }

        try {
            MachineCliAuthAttempted::dispatch($userId, (int) $connection->id, $operation, $provider, $attempt, $outcome, $durationMs, $method);
        } catch (\Throwable $e) {
            try {
                Log::warning('AI Bridge: a MachineCliAuthAttempted listener failed', ['error' => $e::class]);
            } catch (\Throwable) {
                // The logger failing too still costs the caller nothing.
            }
        }
    }

    private static function authUserId(): int|string|null
    {
        try {
            return auth()->id();
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * @param  array<string, mixed>  $body
     * @return array<string, mixed>
     */
    private function relay(Connection $connection, string $method, string $path, #[\SensitiveParameter] array $body): array
    {
        if (! $connection->isBridge() || ($connection->connection_key ?? '') === '') {
            return ['ok' => false, 'code' => 'not_supported', 'error' => 'Only a CLI bridge connection has a machine.'];
        }

        try {
            $relayToken = $this->tokenManager->generate($connection->connection_key, ['scope' => TokenManager::INTERNAL_RELAY_SCOPE], 60);
            $client = Http::withToken($relayToken)->timeout(10)->acceptJson();

            /** @var Response $response */
            $response = $method === 'GET'
                ? $client->get(UpstreamClient::internalApiBase().$path)
                : $client->post(UpstreamClient::internalApiBase().$path, $body);
        } catch (\Throwable $e) {
            Log::info('AI Bridge: could not reach the serve process for a CLI sign-in request', [
                'path' => $path,
                'error' => $e::class,
            ]);

            return ['ok' => false, 'code' => 'unreachable', 'error' => 'The bridge server could not be reached.'];
        }

        $json = $response->json();
        $json = is_array($json) ? $json : [];

        if ($response->successful() && is_bool($json['ok'] ?? null)) {
            return $json;
        }

        return [
            'ok' => false,
            'code' => is_string($json['code'] ?? null) ? $json['code'] : 'unreachable',
            'error' => is_string($json['error'] ?? null) ? $json['error'] : 'The bridge server answered '.$response->status().'.',
            ...(is_string($json['attempt'] ?? null) ? ['attempt' => $json['attempt']] : []),
        ];
    }
}
