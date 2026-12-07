from concurrent.futures import ThreadPoolExecutor

import pytest

from app.guardrails.budget import RequestBudget
from app.schemas.security import Decision, Reason


def test_budget_never_charges_a_denied_request():
    budget = RequestBudget(1)
    assert budget.try_reserve().decision is Decision.ALLOW
    assert budget.try_reserve().reason is Reason.BUDGET_EXHAUSTED
    assert budget.snapshot().used_requests == 1
    assert RequestBudget(0).try_reserve().reason is Reason.BUDGET_EXHAUSTED


def test_stop_is_idempotent_and_blocks_all_later_reservations():
    budget = RequestBudget(2)
    budget.try_reserve()
    budget.stop()
    budget.stop()
    assert budget.try_reserve().reason is Reason.SCAN_STOPPED
    assert budget.snapshot().model_dump() == {"max_requests": 2, "used_requests": 1, "stopped": True}


def test_concurrent_reservations_respect_limit():
    budget = RequestBudget(17)
    with ThreadPoolExecutor(max_workers=12) as workers:
        decisions = list(workers.map(lambda _: budget.try_reserve().decision, range(100)))
    assert decisions.count(Decision.ALLOW) == budget.snapshot().used_requests == 17


@pytest.mark.parametrize("limit", [-1, True, "1", 1.5])
def test_invalid_limit_is_rejected(limit):
    with pytest.raises(ValueError):
        RequestBudget(limit)
