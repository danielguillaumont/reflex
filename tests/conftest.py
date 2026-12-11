"""Test-wide guards. Tests never reach a real cloud account."""

from typing import Any

import pytest

from reflex_responder.sources.aws import AwsSource
from reflex_responder.sources.http import HttpSource


class LiveCallBlocked(RuntimeError):
    pass


@pytest.fixture(autouse=True)
def _block_live_cloud(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    if request.node.get_closest_marker("live") is None:

        def refuse(self: AwsSource) -> Any:
            raise LiveCallBlocked("Live AWS calls are blocked in tests. Use a replay fixture.")

        def refuse_http(self: HttpSource, *args: Any, **kwargs: Any) -> Any:
            raise LiveCallBlocked("Live HTTP calls are blocked in tests. Use a replay fixture.")

        monkeypatch.setattr(AwsSource, "_live_session", refuse)
        if request.node.get_closest_marker("mock_http") is None:
            monkeypatch.setattr(HttpSource, "_live", refuse_http)
        for var in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("AWS_CONFIG_FILE", "/nonexistent/reflex-test-config")
        monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/reflex-test-credentials")
