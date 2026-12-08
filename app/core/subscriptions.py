import fnmatch
from collections.abc import Sequence

MAX_SUBSCRIBED_EVENTS = 50
MAX_EVENT_PATTERN_LENGTH = 128


def normalize_subscribed_events(patterns: Sequence[str]) -> list[str]:
    """Validate, trim, and deduplicate endpoint event subscription patterns."""
    if len(patterns) > MAX_SUBSCRIBED_EVENTS:
        raise ValueError(f"subscribed_events cannot exceed {MAX_SUBSCRIBED_EVENTS} patterns")

    normalized: list[str] = []
    seen: set[str] = set()
    for raw in patterns:
        cleaned = raw.strip()
        if not cleaned or len(cleaned) > MAX_EVENT_PATTERN_LENGTH:
            raise ValueError(
                f"Each event pattern must be between 1 and {MAX_EVENT_PATTERN_LENGTH} chars"
            )
        if any(ch.isspace() for ch in cleaned):
            raise ValueError("Event patterns must not contain whitespace")
        if cleaned not in seen:
            seen.add(cleaned)
            normalized.append(cleaned)
    return normalized


def matches_subscribed_events(event_type: str, subscribed_events: Sequence[str]) -> bool:
    """Return True when subscribed_events is empty (catch-all) or any pattern matches."""
    if not subscribed_events:
        return True
    return any(fnmatch.fnmatchcase(event_type, pattern) for pattern in subscribed_events)