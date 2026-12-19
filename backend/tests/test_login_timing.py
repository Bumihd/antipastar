# A failed login answers the same way and takes as long whether the account
# exists or not (ADR-0002 §1.4): unknown, inactive and wrong password each run
# exactly one bcrypt check.

import statistics
import time
import uuid

import bcrypt
import pytest

from app.core import security

from .conftest import PASSWORD

LOGIN = '/api/v1/auth/login'


@pytest.fixture
def checkpw_calls(monkeypatch):
    calls = []
    real = bcrypt.checkpw

    def counting(password, hashed):
        calls.append(hashed)
        return real(password, hashed)

    monkeypatch.setattr(security.bcrypt, 'checkpw', counting)
    return calls


@pytest.mark.parametrize('case', ['unknown', 'inactive', 'wrong_password'])
def test_failed_login_runs_one_password_check(client, make_user, checkpw_calls, case):
    if case == 'unknown':
        body = {'username': f'nobody-{uuid.uuid4().hex[:8]}', 'password': PASSWORD}
    elif case == 'inactive':
        body = {'username': make_user(is_active=False).username, 'password': PASSWORD}
    else:
        body = {'username': make_user().username, 'password': 'wrong-password'}
    checkpw_calls.clear()
    r = client.post(LOGIN, json=body)
    assert r.status_code == 401
    assert len(checkpw_calls) == 1


def test_failed_logins_give_the_same_answer(client, make_user):
    user = make_user()
    unknown = client.post(LOGIN, json={'username': 'nobody-' + uuid.uuid4().hex[:8], 'password': 'x'})
    wrong = client.post(LOGIN, json={'username': user.username, 'password': 'x'})
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()


def test_dummy_hash_has_the_cost_of_a_real_hash():
    def cost(h: str) -> str:
        return h.split('$')[2]

    assert cost(security._dummy_hash()) == cost(security.hash_password('x'))
    assert security.verify_no_password(PASSWORD) is False


def test_unknown_account_is_not_answered_faster(client, make_user):
    # Coarse check against a bypass of the dummy check: bcrypt dominates both paths.
    # 4 + 4 requests stay below the login rate limit (10).
    user = make_user()

    def median(username: str) -> float:
        times = []
        for _ in range(4):
            t = time.perf_counter()
            r = client.post(LOGIN, json={'username': username, 'password': 'wrong-password'})
            times.append(time.perf_counter() - t)
            assert r.status_code == 401
        return statistics.median(times)

    known = median(user.username)
    unknown = median('nobody-' + uuid.uuid4().hex[:8])
    assert unknown >= 0.5 * known, (unknown, known)
