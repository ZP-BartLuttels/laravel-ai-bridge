<?php

declare(strict_types=1);

namespace Tetrix\AiBridge\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * A sign-in or a sign-out of the CLI on a person's machine ended, for any reason: the machine's
 * result, a time limit, a cancel, or a machine that went away. Fired once per attempt, whether or
 * not anybody reads the state. An attempt that runs while the serve process stops fires nothing,
 * and neither does one of a connection without a row in ai_bridge_connections.
 *
 * Fired in the serve process, so there is no signed-in user: match `$attempt` to the
 * MachineCliAuthAttempted of the start or the sign-out for who asked. A listener holds up every
 * connected bridge while it runs: keep it short or queue it, and never call AiBridge::cliAuth()
 * from it, which would wait for this same process. Never carries the link, the code or a key.
 */
class MachineCliAuthFinished
{
    use Dispatchable;

    public function __construct(
        public readonly int $connectionId,
        public readonly string $provider,
        public readonly string $attempt,
        /** `sign_in` or `sign_out`. */
        public readonly string $operation,
        /** For a sign-in: `login` or `token` (the sign-in for a year); null for a sign-out. */
        public readonly ?string $method,
        /** `done` or `failed`. */
        public readonly string $outcome,
        /** For `failed`: one of CliAuthAttempts::REASONS; else null. */
        public readonly ?string $reason = null,
    ) {}
}
