import pytest
from p2pinvite import Identity, InviteManager, Ledger, Mailbox

T0 = 1_800_000_000
HOUR = 3600


@pytest.fixture
def alice():
    return Identity.generate()


@pytest.fixture
def bob():
    return Identity.generate()


@pytest.fixture
def mgr(alice):
    return InviteManager(alice, Ledger())


@pytest.fixture
def mailbox():
    return Mailbox(clock=lambda: T0)
