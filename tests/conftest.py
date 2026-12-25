import pytest

from cofre import db, migrations
from cofre.config import Settings


@pytest.fixture()
def settings(tmp_path):
    return Settings(
        data_dir=tmp_path, db_path=tmp_path / "cofre.db", backup_dir=tmp_path / "backups",
        secret_key="test-secret", audit_key=b"test-audit-key", cookie_secure=False,
        argon2_memory_kib=64, argon2_time_cost=1, argon2_parallelism=1,
        login_rate_limit=1000,
    )


@pytest.fixture()
def conn(settings):
    connection = db.connect(settings.db_path)
    migrations.upgrade(connection)
    yield connection
    connection.close()
