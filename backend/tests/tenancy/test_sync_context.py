# FastAPI runs sync dependencies and sync endpoints in separate threadpool
# calls with copied contexts. The organisation travels on the request's
# Session, so an organisation resolved in a sync auth dependency reaches sync
# and async endpoints and further dependencies.

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_api_key, get_data_user
from app.models.models import ApiKey, DomainRule

probe = FastAPI()


def _seen(db: Session) -> dict:
    return {
        'org': db.connection().execute(text("SELECT current_setting('app.org_id', true)")).scalar(),
        'patterns': list(db.scalars(select(DomainRule.pattern))),
    }


def chained(api_key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)) -> dict:
    """A second sync dependency after the auth dependency."""
    return _seen(db)


@probe.get('/sync')
def sync_endpoint(db: Session = Depends(get_db), api_key: ApiKey = Depends(get_api_key)):
    return _seen(db)


@probe.get('/async')
async def async_endpoint(db: Session = Depends(get_db), api_key: ApiKey = Depends(get_api_key)):
    return _seen(db)


@probe.get('/chained')
def chained_endpoint(seen: dict = Depends(chained), db: Session = Depends(get_db)):
    return {'dependency': seen, 'endpoint': _seen(db)}


@probe.get('/token')
def token_endpoint(db: Session = Depends(get_db), user=Depends(get_data_user)):
    return _seen(db)


def test_org_from_a_sync_dependency_reaches_sync_and_async_endpoints(orgs):
    expected = {'org': str(orgs.b.org), 'patterns': ['b-leak-domain.example']}
    with TestClient(probe) as client:
        headers = {'X-API-Key': orgs.b.api_key}
        assert client.get('/sync', headers=headers).json() == expected
        assert client.get('/async', headers=headers).json() == expected
        assert client.get('/chained', headers=headers).json() == {'dependency': expected, 'endpoint': expected}
        token = client.get('/token', headers={'Authorization': f'Bearer {orgs.b.token}'}).json()
        assert token == expected
        # Dashboard user: the default organisation
        assert client.get('/token', headers=orgs.admin).json() == {
            'org': str(orgs.a.org),
            'patterns': ['a-leak-domain.example'],
        }
