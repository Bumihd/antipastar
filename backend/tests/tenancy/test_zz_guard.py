# Runs after the cross-tenant suite (file order): the probes switched row-level
# security and the app filter off and on again; nothing may stay off.

from app.core import tenancy
from tests.tenancy.conftest import rls_off_tables


def test_rls_and_app_filter_are_on_after_the_probes():
    assert rls_off_tables() == []
    assert tenancy.APP_FILTER is True
