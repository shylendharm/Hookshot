import uuid
from dataclasses import dataclass

from redis.asyncio import Redis

_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local override_now = tonumber(ARGV[3])
local member = ARGV[4]

local now_ms = override_now
if now_ms < 0 then
    local t = redis.call('TIME')
    now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local window_start = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)

local current_count = redis.call('ZCARD', key)
if current_count < limit then
    redis.call('ZADD', key, now_ms, member)
    redis.call('PEXPIRE', key, window_ms)
    return {1, current_count + 1, 0}
end

local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local retry_after_ms = window_ms
if #oldest >= 2 then
    local oldest_score = tonumber(oldest[2])
    retry_after_ms = math.max(1, (oldest_score + window_ms) - now_ms)
end
redis.call('PEXPIRE', key, window_ms)
return {0, current_count, retry_after_ms}
"""


@dataclass(frozen=True, slots=True)
class RateLimitResult:
    """Outcome of an atomic sliding-window rate-limit check."""

    allowed: bool
    current_count: int
    limit: int
    retry_after_ms: int


def rate_limit_key(endpoint_id: uuid.UUID) -> str:
    """Build the Redis key storing an endpoint's sliding-window timestamps."""
    return f"ratelimit:endpoint:{endpoint_id}"


async def acquire_sliding_window_limit(
    redis: Redis,
    *,
    key: str,
    limit: int,
    window_ms: int = 1000,
    now_ms: int | None = None,
) -> RateLimitResult:
    """Attempt to acquire one slot against an arbitrary Redis sliding-window key."""
    if not key:
        raise ValueError("key must not be empty")
    if limit <= 0:
        raise ValueError("limit must be positive")
    if window_ms <= 0:
        raise ValueError("window_ms must be positive")
    if now_ms is not None and now_ms < 0:
        raise ValueError("now_ms must be non-negative when provided")

    script = redis.register_script(_SLIDING_WINDOW_LUA)
    raw_result = await script(
        keys=[key],
        args=[
            limit,
            window_ms,
            -1 if now_ms is None else now_ms,
            uuid.uuid4().hex,
        ],
    )

    allowed_flag = int(raw_result[0])
    current_count = int(raw_result[1])
    retry_after_ms = int(raw_result[2])
    return RateLimitResult(
        allowed=allowed_flag == 1,
        current_count=current_count,
        limit=limit,
        retry_after_ms=retry_after_ms,
    )


async def acquire_rate_limit(
    redis: Redis,
    *,
    endpoint_id: uuid.UUID,
    limit: int,
    window_ms: int = 1000,
    now_ms: int | None = None,
) -> RateLimitResult:
    """Attempt to acquire one rate-limit slot for an endpoint atomically in Redis."""
    return await acquire_sliding_window_limit(
        redis,
        key=rate_limit_key(endpoint_id),
        limit=limit,
        window_ms=window_ms,
        now_ms=now_ms,
    )