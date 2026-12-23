<?php

declare(strict_types=1);

namespace Tetrix\AiBridge\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * A step of the CLI's own sign-in on a person's machine was asked for through
 * AiBridge::cliAuth(): a start, a code, a cancel or a sign-out, whatever its outcome. Reading the state fires
 * nothing.
 *
 * For a host to keep an audit trail of who signed a machine's CLI in. Never carries the link or
 * the code. `$outcome` is `ok`, or the answer's code (`already_running`, `expired`, `wrong_code`,
 * `not_supported`, `cli_auth_unsupported`, `not_connected`, `send_failed`, `unreachable`).
 *
 * Fired in the process that called AiBridge::cliAuth(), after the answer; `$userId` is the
 * signed-in user there, or null (a queued job, a console command).
 */
class MachineCliAuthAttempted
{
    use Dispatchable;

    public function __construct(
        public readonly int|string|null $userId,
        public readonly int $connectionId,
        /** `start`, `code`, `cancel` or `sign_out`. */
        public readonly string $operation,
        public readonly string $provider,
        public readonly ?string $attempt,
        public readonly string $outcome,
        public readonly int $durationMs,
        /** For a start: `login` or `token` (the sign-in for a year); else null. */
        public readonly ?string $method = null,
    ) {}
}
