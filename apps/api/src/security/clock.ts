// Time is injected, never read directly, wherever a security decision depends on it: one-time
// code steps, challenge and token expiry, step-up freshness, account locks. Tests pass a clock
// they can move; nothing sleeps to wait for a window to pass.
//
// Session idle/absolute expiry is the exception: it is enforced by the database's own clock
// inside auth_session_lookup() (001_init.sql).
export type Clock = () => Date;

export const systemClock: Clock = () => new Date();
