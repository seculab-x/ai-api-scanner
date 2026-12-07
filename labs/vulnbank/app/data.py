"""Repeatable synthetic bank data."""

USERS = {
    "alice": {"id": "alice", "name": "주보안", "role": "user", "branch": "가상 서울지점"},
    "bob": {"id": "bob", "name": "김철수", "role": "user", "branch": "가상 부산지점"},
    "admin": {"id": "admin", "name": "관리자", "role": "admin", "branch": "가상 본점"},
}

ACCOUNTS = {
    "a1": {"id": "a1", "owner_id": "alice", "number": "TEST-10-0001", "type": "입출금", "balance": 2500000},
    "a2": {"id": "a2", "owner_id": "alice", "number": "TEST-10-0002", "type": "저축", "balance": 10000000},
    "b1": {"id": "b1", "owner_id": "bob", "number": "TEST-20-0001", "type": "입출금", "balance": 3760000},
}

TRANSACTIONS = [
    {"account_id": "a1", "at": "2026-12-06T17:20:00+09:00", "type": "출금",
     "description": "카드 대금", "amount": -500000, "balance": 2500000},
    {"account_id": "a1", "at": "2026-12-05T09:00:00+09:00", "type": "입금",
     "description": "급여 입금", "amount": 3000000, "balance": 3000000},
    {"account_id": "a2", "at": "2026-12-04T13:35:00+09:00", "type": "입금",
     "description": "계좌 이체", "amount": 10000000, "balance": 10000000},
    {"account_id": "b1", "at": "2026-12-06T14:10:00+09:00", "type": "출금",
     "description": "ATM 출금", "amount": -200000, "balance": 3760000},
    {"account_id": "b1", "at": "2026-12-05T11:50:00+09:00", "type": "출금",
     "description": "공과금 납부", "amount": -40000, "balance": 3960000},
    {"account_id": "b1", "at": "2026-12-04T09:00:00+09:00", "type": "입금",
     "description": "급여 입금", "amount": 4000000, "balance": 4000000},
]


def accounts_for(user_id):
    return [account for account in ACCOUNTS.values() if account["owner_id"] == user_id]
