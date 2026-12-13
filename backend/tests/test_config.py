import pytest

from app.core.config import Settings


@pytest.mark.parametrize(
    'url, expected',
    [
        # Installations write postgresql:// into .env (SQLAlchemy 2.1 would pick psycopg 3)
        ('postgresql://u:p@db:5432/pastegate', 'postgresql+psycopg2://u:p@db:5432/pastegate'),
        ('postgres://u:p@db/pastegate', 'postgresql+psycopg2://u:p@db/pastegate'),
        ('postgresql+psycopg2:///pastegate_test', 'postgresql+psycopg2:///pastegate_test'),
    ],
)
def test_database_url_names_the_driver(url, expected):
    assert Settings(database_url=url).database_url == expected


def test_default_database_url_names_the_driver():
    assert Settings.model_fields['database_url'].default.startswith('postgresql+psycopg2://')
