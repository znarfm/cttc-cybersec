from collections import deque
import time
import threading
from typing import Dict, Optional
from threat_types import MitigationStatus, MitigationResponse

class BruteForceMitigator:
    def __init__(self, max_failures: int, window_seconds: float, block_duration: float):
        """
        Lightweight brute-force detection using Sliding Window Log.
        
        Args:
            max_failures: Max allowed failed logins in sliding window.
            window_seconds: Time window in seconds to count failures.
            block_duration: Penalty block time in seconds.
        """
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.block_duration = block_duration
        
        # Thread-safety lock for concurrent process_attempt calls (e.g. multi-threaded Flask)
        self.lock = threading.Lock()
        
        # Track failed attempts per IP: IP -> deque of failure timestamps
        self.failed_logs: Dict[str, deque] = {}
        # Track active blocks: IP -> block expiration timestamp
        self.active_blocks: Dict[str, float] = {}

    def process_attempt(
        self, ip: str, username: str, is_success: bool, timestamp: Optional[float] = None
    ) -> MitigationResponse:
        """
        Process login event. Returns MitigationResponse and updates internal state.
        Supports state transitions: Untracked -> Evaluated -> Blocked -> Self-healed.
        Uses a thread lock to ensure thread safety under concurrent requests.
        """
        now = timestamp if timestamp is not None else time.time()

        with self.lock:
            # State transition 1: Check active block (O(1) lookup)
            if ip in self.active_blocks:
                expiry = self.active_blocks[ip]
                if now < expiry:
                    # State remains: Blocked
                    return MitigationResponse(
                        status=MitigationStatus.REJECTED_ACTIVE_BLOCK,
                        blocked_until=expiry,
                        remaining_attempts=0
                    )
                else:
                    # State transition: Blocked -> Self-healed (Untracked)
                    del self.active_blocks[ip]

            # State transition 2: Successful logins clear failed history (self-healing / memory efficiency)
            if is_success:
                if ip in self.failed_logs:
                    del self.failed_logs[ip]
                return MitigationResponse(
                    status=MitigationStatus.ALLOWED,
                    remaining_attempts=self.max_failures
                )

            # State transition 3: Handle failed login
            if ip not in self.failed_logs:
                self.failed_logs[ip] = deque()
            
            # Log failure
            self.failed_logs[ip].append(now)

            # Sliding window cleanup: garbage collect expired failures to prevent memory leak
            cutoff = now - self.window_seconds
            attempts = self.failed_logs[ip]
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()

            failed_count = len(attempts)
            remaining = max(0, self.max_failures - failed_count)

            if failed_count >= self.max_failures:
                # State transition: Evaluated -> Blocked
                blocked_until = now + self.block_duration
                self.active_blocks[ip] = blocked_until
                
                # Clear window log to conserve memory since block is now active
                del self.failed_logs[ip]
                
                return MitigationResponse(
                    status=MitigationStatus.BLOCK_TRIGGERED,
                    blocked_until=blocked_until,
                    remaining_attempts=0
                )

            # State remains: Evaluated (under limit)
            return MitigationResponse(
                status=MitigationStatus.DENIED,
                remaining_attempts=remaining
            )
