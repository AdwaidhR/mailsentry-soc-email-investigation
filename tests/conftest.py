import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest

from app import create_app


@pytest.fixture
def app(tmp_path):
    a = create_app({"TESTING": True, "DB_PATH": str(tmp_path / "t.db"), "START_MONITOR": False, "SECRET_KEY": "test"})
    return a


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def db(app):
    return app.db


def csrf(client):
    client.get("/analyse")
    with client.session_transaction() as s:
        return s["_csrf"]
