import os
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

# Інтеграційні тести потребують окремої тестової БД (її буде очищено!):
#   TEST_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/drophunter_test pytest
if os.environ.get("TEST_DATABASE_URL"):
    os.environ["DATABASE_URL"] = os.environ["TEST_DATABASE_URL"]


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES
