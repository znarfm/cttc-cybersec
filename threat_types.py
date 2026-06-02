from dataclasses import dataclass
from enum import Enum
from typing import Optional

class MitigationStatus(Enum):
    ALLOWED = "ALLOWED"                          # Success, no threat detected
    DENIED = "DENIED"                            # Failed attempt recorded, under limit
    BLOCK_TRIGGERED = "BLOCK_TRIGGERED"          # Failure threshold reached, IP blocked
    REJECTED_ACTIVE_BLOCK = "REJECTED_ACTIVE_BLOCK"  # Blocked IP attempting login

@dataclass(frozen=True)
class LoginEvent:
    ip: str
    username: str
    is_success: bool
    timestamp: float

@dataclass(frozen=True)
class MitigationResponse:
    status: MitigationStatus
    blocked_until: Optional[float] = None
    remaining_attempts: int = 0
