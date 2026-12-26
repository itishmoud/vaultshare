import pytest

from app.ratelimit import reset_rate_limiter


@pytest.fixture(autouse=True)
def clear_rate_limiter() -> None:
    reset_rate_limiter()
