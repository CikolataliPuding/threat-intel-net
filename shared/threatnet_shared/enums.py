"""Ortak sabitler (PROJECT_SPEC Bölüm 10)."""
from enum import StrEnum


class SensorType(StrEnum):
    HONEYPOT_SSH = "honeypot_ssh"
    HONEYPOT_HTTP = "honeypot_http"
    AUTH_LOG = "auth_log"


class Zone(StrEnum):
    DMZ = "dmz"
    INTERNAL = "internal"


class SensorStatus(StrEnum):
    QUARANTINED = "QUARANTINED"
    ACTIVE = "ACTIVE"
    OFFLINE = "OFFLINE"
    DISABLED = "DISABLED"
    REJECTED = "REJECTED"


class EventType(StrEnum):
    """Kapalı liste DEĞİLDİR: tanınmayan tür reddedilmez, unknown_event_score alır."""

    CONNECTION = "connection"
    LOGIN_FAILED = "login_failed"
    LOGIN_SUCCESS = "login_success"
    COMMAND = "command"
    FILE_DOWNLOAD = "file_download"
    HTTP_PROBE = "http_probe"
    HTTP_EXPLOIT_ATTEMPT = "http_exploit_attempt"


class IPClass(StrEnum):
    PUBLIC = "public"
    PRIVATE = "private"
    RESERVED = "reserved"


class Outcome(StrEnum):
    AUTO_BLOCK = "AUTO_BLOCK"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    ALERT = "ALERT"
    MONITOR = "MONITOR"


class IndicatorState(StrEnum):
    DETECTED = "DETECTED"
    ENRICHED = "ENRICHED"
    SCORED = "SCORED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    BLOCKED = "BLOCKED"
    BLOCK_FAILED = "BLOCK_FAILED"
    ALERTED = "ALERTED"
    MONITORING = "MONITORING"
    EXPIRED = "EXPIRED"


class ActionType(StrEnum):
    BLOCK = "BLOCK"
    UNBLOCK = "UNBLOCK"


class ProviderStatus(StrEnum):
    OK = "ok"
    CACHED = "cached"
    SKIPPED = "skipped"
    RATE_LIMITED = "rate_limited"
    CIRCUIT_OPEN = "circuit_open"
    ERROR = "error"
    NOT_APPLICABLE = "not_applicable"


class Completeness(StrEnum):
    FULL = "full"
    PARTIAL = "partial"
    NONE = "none"


SCHEMA_VERSION = "1.0"

# Exchange / kuyruk adları (PROJECT_SPEC Bölüm 11)
EXCHANGE_EVENTS = "threatnet.events"
EXCHANGE_DECISIONS = "threatnet.decisions"
EXCHANGE_ALERTS = "threatnet.alerts"
EXCHANGE_CONFIG_RELOAD = "threatnet.config.reload"
QUEUE_RAW_EVENTS = "raw-events"
QUEUE_HEARTBEATS = "sensor-heartbeats"
QUEUE_ACTIONS = "actions"
