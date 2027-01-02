import httpx
import pytest

from centinelagents import feed


@pytest.fixture(autouse=True)
def no_network(monkeypatch, tmp_path_factory):
    """The tests do not depend on what was published today: without a fake server, there is no network and nothing downloaded."""
    def refuse(request):
        raise httpx.ConnectError("no network in the tests")

    monkeypatch.setenv("CENTINEL_CACHE", str(tmp_path_factory.mktemp("cache")))
    monkeypatch.setattr(feed, "_client", lambda: httpx.Client(transport=httpx.MockTransport(refuse)))
