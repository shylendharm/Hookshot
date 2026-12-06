import uuid
from dataclasses import dataclass
from enum import StrEnum

from redis.asyncio import Redis

DEFAULT_FAILURE_THRESHOLD = 5
DEFAULT_COOLDOWN_MS = 30_000
DEFAULT_PROBE_LEASE_MS = 35_000
_MIN_IDLE_TTL_MS = 60_000


class CircuitState(StrEnum):
    """Distributed circuit breaker states for an endpoint."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


@dataclass(frozen=True, slots=True)
class CircuitCheckResult:
    """Result of checking whether a request may proceed through the circuit."""

    allowed: bool
    state: CircuitState
    failures: int
    retry_after_ms: int


@dataclass(frozen=True, slots=True)
class CircuitStatus:
    """Read-only snapshot of an endpoint's circuit breaker state."""

    state: CircuitState
    failures: int
    opened_until_ms: int
    probe_inflight: bool


_CHECK_CIRCUIT_LUA = """
local key = KEYS[1]
local cooldown_ms = tonumber(ARGV[1])
local probe_lease_ms = tonumber(ARGV[2])
local idle_ttl_ms = tonumber(ARGV[3])
local override_now = tonumber(ARGV[4])

local now_ms = override_now
if now_ms < 0 then
    local t = redis.call('TIME')
    now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local state = redis.call('HGET', key, 'state')
if not state then
    return {1, 'CLOSED', 0, 0}
end

local failures = tonumber(redis.call('HGET', key, 'failures')) or 0
local opened_until_ms = tonumber(redis.call('HGET', key, 'opened_until_ms')) or 0
local probe_inflight = tonumber(redis.call('HGET', key, 'probe_inflight')) or 0
local probe_expires_at_ms = tonumber(redis.call('HGET', key, 'probe_expires_at_ms')) or 0

if state == 'CLOSED' then
    return {1, 'CLOSED', failures, 0}
end

if state == 'OPEN' then
    if now_ms < opened_until_ms then
        local retry_after_ms = math.max(1, opened_until_ms - now_ms)
        return {0, 'OPEN', failures, retry_after_ms}
    end
    redis.call(
        'HSET',
        key,
        'state', 'HALF_OPEN',
        'probe_inflight', '1',
        'probe_expires_at_ms', tostring(now_ms + probe_lease_ms)
    )
    redis.call('PEXPIRE', key, idle_ttl_ms)
    return {1, 'HALF_OPEN', failures, 0}
end

if state == 'HALF_OPEN' then
    if probe_inflight == 1 and now_ms < probe_expires_at_ms then
        local retry_after_ms = math.max(1, math.min(5000, probe_expires_at_ms - now_ms))
        return {0, 'HALF_OPEN', failures, retry_after_ms}
    end
    redis.call(
        'HSET',
        key,
        'probe_inflight', '1',
        'probe_expires_at_ms', tostring(now_ms + probe_lease_ms)
    )
    redis.call('PEXPIRE', key, idle_ttl_ms)
    return {1, 'HALF_OPEN', failures, 0}
end

return {1, 'CLOSED', 0, 0}
"""


_RECORD_FAILURE_LUA = """
local key = KEYS[1]
local failure_threshold = tonumber(ARGV[1])
local cooldown_ms = tonumber(ARGV[2])
local idle_ttl_ms = tonumber(ARGV[3])
local override_now = tonumber(ARGV[4])

local now_ms = override_now
if now_ms < 0 then
    local t = redis.call('TIME')
    now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local state = redis.call('HGET', key, 'state') or 'CLOSED'
local failures = tonumber(redis.call('HGET', key, 'failures')) or 0

if state == 'HALF_OPEN' then
    local opened_until_ms = now_ms + cooldown_ms
    redis.call(
        'HSET',
        key,
        'state', 'OPEN',
        'failures', tostring(failure_threshold),
        'opened_until_ms', tostring(opened_until_ms),
        'probe_inflight', '0',
        'probe_expires_at_ms', '0'
    )
    redis.call('PEXPIRE', key, idle_ttl_ms)
    return {'OPEN', failure_threshold, cooldown_ms}
end

local new_failures = failures + 1
if new_failures >= failure_threshold then
    local opened_until_ms = now_ms + cooldown_ms
    redis.call(
        'HSET',
        key,
        'state', 'OPEN',
        'failures', tostring(new_failures),
        'opened_until_ms', tostring(opened_until_ms),
        'probe_inflight', '0',
        'probe_expires_at_ms', '0'
    )
    redis.call('PEXPIRE', key, idle_ttl_ms)
    return {'OPEN', new_failures, cooldown_ms}
end

redis.call(
    'HSET',
    key,
    'state', 'CLOSED',
    'failures', tostring(new_failures),
    'opened_until_ms', '0',
    'probe_inflight', '0',
    'probe_expires_at_ms', '0'
)
redis.call('PEXPIRE', key, idle_ttl_ms)
return {'CLOSED', new_failures, 0}
"""


def circuit_breaker_key(endpoint_id: uuid.UUID) -> str:
    """Build the Redis Hash key storing circuit breaker state for an endpoint."""
    return f"cb:endpoint:{endpoint_id}"


def _idle_ttl_ms(cooldown_ms: int, probe_lease_ms: int) -> int:
    return max(_MIN_IDLE_TTL_MS, cooldown_ms * 10 + probe_lease_ms)


async def check_circuit(
    redis: Redis,
    *,
    endpoint_id: uuid.UUID,
    cooldown_ms: int = DEFAULT_COOLDOWN_MS,
    probe_lease_ms: int = DEFAULT_PROBE_LEASE_MS,
    now_ms: int | None = None,
) -> CircuitCheckResult:
    """Check if an outbound request is permitted and handle OPEN -> HALF_OPEN probing."""
    if cooldown_ms <= 0:
        raise ValueError("cooldown_ms must be positive")
    if probe_lease_ms <= 0:
        raise ValueError("probe_lease_ms must be positive")
    if now_ms is not None and now_ms < 0:
        raise ValueError("now_ms must be non-negative when provided")

    script = redis.register_script(_CHECK_CIRCUIT_LUA)
    raw = await script(
        keys=[circuit_breaker_key(endpoint_id)],
        args=[
            cooldown_ms,
            probe_lease_ms,
            _idle_ttl_ms(cooldown_ms, probe_lease_ms),
            -1 if now_ms is None else now_ms,
        ],
    )
    return CircuitCheckResult(
        allowed=int(raw[0]) == 1,
        state=CircuitState(str(raw[1])),
        failures=int(raw[2]),
        retry_after_ms=int(raw[3]),
    )


async def record_circuit_success(redis: Redis, *, endpoint_id: uuid.UUID) -> CircuitState:
    """Reset the circuit back to CLOSED (zero failures) on a 2xx delivery."""
    await redis.delete(circuit_breaker_key(endpoint_id))
    return CircuitState.CLOSED


async def record_circuit_failure(
    redis: Redis,
    *,
    endpoint_id: uuid.UUID,
    failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
    cooldown_ms: int = DEFAULT_COOLDOWN_MS,
    now_ms: int | None = None,
) -> CircuitCheckResult:
    """Increment failure count or trip/re-open the circuit breaker atomically."""
    if failure_threshold <= 0:
        raise ValueError("failure_threshold must be positive")
    if cooldown_ms <= 0:
        raise ValueError("cooldown_ms must be positive")
    if now_ms is not None and now_ms < 0:
        raise ValueError("now_ms must be non-negative when provided")

    script = redis.register_script(_RECORD_FAILURE_LUA)
    raw = await script(
        keys=[circuit_breaker_key(endpoint_id)],
        args=[
            failure_threshold,
            cooldown_ms,
            _idle_ttl_ms(cooldown_ms, DEFAULT_PROBE_LEASE_MS),
            -1 if now_ms is None else now_ms,
        ],
    )
    state = CircuitState(str(raw[0]))
    failures = int(raw[1])
    retry_after_ms = int(raw[2])
    return CircuitCheckResult(
        allowed=state == CircuitState.CLOSED,
        state=state,
        failures=failures,
        retry_after_ms=retry_after_ms,
    )


async def get_circuit_status(redis: Redis, *, endpoint_id: uuid.UUID) -> CircuitStatus:
    """Read current circuit breaker state for dashboards without mutating it."""
    data = await redis.hgetall(circuit_breaker_key(endpoint_id))
    if not data:
        return CircuitStatus(
            state=CircuitState.CLOSED,
            failures=0,
            opened_until_ms=0,
            probe_inflight=False,
        )

    return CircuitStatus(
        state=CircuitState(data.get("state", CircuitState.CLOSED.value)),
        failures=int(data.get("failures", "0")),
        opened_until_ms=int(data.get("opened_until_ms", "0")),
        probe_inflight=data.get("probe_inflight", "0") == "1",
    )