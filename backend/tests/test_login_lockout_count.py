"""The failed-login count that decides a lockout must not miss or forget failures."""

import pytest

from app.db import security

pytestmark = pytest.mark.asyncio(loop_scope="session")


async def _try(username, success, ip="10.0.0.1"):
    await security.record_login_attempt(username, success=success, ip=ip)


async def test_attempts_in_the_same_clock_tick_keep_their_order(fresh_database, monkeypatch):
    tick = security._now()
    monkeypatch.setattr(security, "_now", lambda: tick)
    for success in (False, False, True, False):
        await _try("bob", success)
    assert await security.count_recent_failures(username="bob") == 1
    await _try("bob", True)
    assert await security.count_recent_failures(username="bob") == 0


async def test_logging_in_to_your_own_account_does_not_hide_guesses_at_others(fresh_database):
    for i in range(12):
        await _try(f"victim{i}", False)
        await _try("attacker", True)
    assert await security.count_recent_failures(ip="10.0.0.1") == 12


async def test_a_colleague_who_mistypes_then_gets_in_leaves_nothing_behind(fresh_database):
    for name in ("ann", "ben"):
        await _try(name, False)
        await _try(name, True)
    assert await security.count_recent_failures(ip="10.0.0.1") == 0
