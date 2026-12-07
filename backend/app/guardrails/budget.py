"""Thread-safe in-process request reservations for a single scan."""

from threading import Lock

from app.schemas.security import BudgetState, PolicyResult, PolicyType, Reason


class RequestBudget:
    def __init__(self, max_requests: int):
        if type(max_requests) is not int or max_requests < 0:
            raise ValueError("max_requests must be a non-negative integer")
        self._max_requests = max_requests
        self._used_requests = 0
        self._stopped = False
        self._lock = Lock()

    def try_reserve(self) -> PolicyResult:
        with self._lock:
            if self._stopped:
                reason = Reason.SCAN_STOPPED
            elif self._used_requests >= self._max_requests:
                reason = Reason.BUDGET_EXHAUSTED
            else:
                self._used_requests += 1
                reason = Reason.REQUEST_RESERVED
            return PolicyResult(policy_type=PolicyType.BUDGET, reason=reason)

    def stop(self) -> None:
        with self._lock:
            self._stopped = True

    def snapshot(self) -> BudgetState:
        with self._lock:
            return BudgetState(
                max_requests=self._max_requests,
                used_requests=self._used_requests,
                stopped=self._stopped,
            )
