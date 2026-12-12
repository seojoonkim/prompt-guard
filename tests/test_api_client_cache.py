import hashlib
import json
from types import SimpleNamespace
from uuid import UUID

from prompt_guard import PromptGuard
from prompt_guard import api_client
from prompt_guard.api_cache import read_state, write_state
from prompt_guard.api_client import PGAPIClient


def bundle(tier, value):
    content = f'- pattern: "{value}"\n'
    return {
        "tier": tier,
        "content": content,
        "checksum": hashlib.sha256(content.encode()).hexdigest()[:16],
    }


def connect(monkeypatch, bundles, calls):
    def manifest(_client):
        calls.append("manifest")
        if bundles is None:
            return None
        return {"tiers": {tier: {"checksum": data["checksum"]} for tier, data in bundles.items()}}

    def fetch(_client, tier):
        calls.append(tier)
        return bundles.get(tier) if bundles else None

    monkeypatch.setattr(PGAPIClient, "get_manifest", manifest)
    monkeypatch.setattr(PGAPIClient, "fetch_patterns", fetch)


def test_cache_refresh_downloads_only_changed_tiers_and_works_offline(monkeypatch, tmp_path):
    now = [1_790_000_000]
    monkeypatch.setattr(api_client, "time", lambda: now[0])
    bundles = {"early": bundle("early", "oldword"), "premium": bundle("premium", "premiumword")}
    calls = []
    connect(monkeypatch, bundles, calls)
    client = PGAPIClient(cache_dir=tmp_path)
    assert [p["pattern"] for p in client.fetch_extra_patterns()] == ["oldword", "premiumword"]
    assert calls == ["manifest", "early", "premium"]

    calls.clear()
    client = PGAPIClient(cache_dir=tmp_path)
    assert len(client.fetch_extra_patterns()) == 2
    assert calls == []

    now[0] += api_client.PATTERN_INTERVAL
    bundles["early"] = bundle("early", "newword")
    assert [p["pattern"] for p in client.fetch_extra_patterns()] == ["newword", "premiumword"]
    assert calls == ["manifest", "early"]

    calls.clear()
    now[0] += api_client.PATTERN_INTERVAL
    connect(monkeypatch, None, calls)
    offline = PGAPIClient(cache_dir=tmp_path)
    assert [p["pattern"] for p in offline.fetch_extra_patterns()] == ["newword", "premiumword"]
    assert calls == ["manifest"]
    assert not offline.pattern_refresh_due()


def test_corrupt_cache_and_remote_checksum_mismatch_keep_known_good_data(monkeypatch, tmp_path):
    now = [1_790_000_000]
    monkeypatch.setattr(api_client, "time", lambda: now[0])
    bundles = {"early": bundle("early", "goodword"), "premium": bundle("premium", "premiumword")}
    calls = []
    connect(monkeypatch, bundles, calls)
    client = PGAPIClient(cache_dir=tmp_path)
    assert len(client.fetch_extra_patterns()) == 2
    state = read_state(client._pattern_state_path)
    state["patterns"]["early"]["content"] = '- pattern: "forgedword"\n'
    write_state(client._pattern_state_path, state)
    calls.clear()
    client = PGAPIClient(cache_dir=tmp_path)
    assert [p["pattern"] for p in client.fetch_extra_patterns()] == ["goodword", "premiumword"]
    assert calls == ["manifest", "early"]

    now[0] += api_client.PATTERN_INTERVAL
    bundles["early"] = bundle("early", "newword")
    bundles["early"]["checksum"] = "0000000000000000"
    assert [p["pattern"] for p in client.fetch_extra_patterns()] == ["goodword", "premiumword"]
    assert len(PGAPIClient(api_key="another-key", cache_dir=tmp_path).fetch_extra_patterns()) == 1


def test_activity_is_opt_in_daily_and_uses_only_random_id(monkeypatch, tmp_path):
    now = [1_790_000_000]
    monkeypatch.setattr(api_client, "time", lambda: now[0])
    requests = []

    class Response:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *_error):
            return None

    def open_request(request, *, timeout):
        requests.append(request)
        assert timeout == 2
        return Response()

    monkeypatch.setattr(api_client.urllib.request, "build_opener", lambda *_args: SimpleNamespace(open=open_request))
    default = PGAPIClient(cache_dir=tmp_path)
    default._record_opt_in_activity()
    assert requests == []
    assert list(tmp_path.iterdir()) == []

    active = PGAPIClient(cache_dir=tmp_path, usage_telemetry=True)
    active._record_opt_in_activity()
    active._record_opt_in_activity()
    assert len(requests) == 1
    payload = json.loads(requests[0].data)
    assert set(payload) == {"installationId"}
    assert UUID(payload["installationId"]).version == 4
    assert requests[0].full_url.endswith("/api/v1/usage")

    now[0] += 86_400
    PGAPIClient(cache_dir=tmp_path, usage_telemetry=True)._record_opt_in_activity()
    assert json.loads(requests[1].data) == payload
    PGAPIClient(api_url="http://example.test", cache_dir=tmp_path, usage_telemetry=True)._record_opt_in_activity()
    assert len(requests) == 2


def test_engine_respects_offline_mode_and_explicit_user_opt_in(monkeypatch):
    options = []

    def fetch(client):
        options.append(client.usage_telemetry)
        return []

    monkeypatch.setattr(PGAPIClient, "fetch_extra_patterns", fetch)
    monkeypatch.setenv("PG_API_ENABLED", "false")
    PromptGuard(config={"api": {"enabled": True, "usage_telemetry": True}})
    assert options == []

    monkeypatch.setenv("PG_API_ENABLED", "true")
    monkeypatch.delenv("PG_API_USAGE_TELEMETRY", raising=False)
    PromptGuard()
    PromptGuard(config={"api": {"usage_telemetry": True}})
    monkeypatch.setenv("PG_API_USAGE_TELEMETRY", "false")
    PromptGuard(config={"api": {"usage_telemetry": True}})
    assert options == [False, True, False]


def test_running_engine_refreshes_patterns_and_invalidates_old_decisions(monkeypatch):
    import threading

    import prompt_guard.engine as engine

    initial = {"pattern": "oldword", "source": "early"}
    replacement = {"pattern": "newword", "source": "early"}
    results = iter(([initial], [replacement]))
    monkeypatch.setenv("PG_API_ENABLED", "true")
    monkeypatch.setattr(PGAPIClient, "fetch_extra_patterns", lambda _client: next(results))
    monkeypatch.setattr(PGAPIClient, "pattern_refresh_due", lambda _client: True)
    threads = []

    def make_thread(**options):
        thread = threading.Thread(**options)
        threads.append(thread)
        return thread

    monkeypatch.setattr(engine, "Thread", make_thread)
    guard = PromptGuard()
    guard._cache.put("0\nhello", "SAFE", "ALLOW", [], 0)
    guard._refresh_api_patterns_if_due()
    threads[0].join(timeout=2)
    assert not threads[0].is_alive()
    assert guard._api_extra_patterns == [replacement]
    assert guard._api_pattern_generation == 1
    assert guard._cache.get("0\nhello") is None


def test_concurrent_client_reuses_in_progress_cache_refresh(monkeypatch, tmp_path):
    from prompt_guard.api_cache import lock_state

    calls = []
    connect(monkeypatch, {"early": bundle("early", "word")}, calls)
    client = PGAPIClient(cache_dir=tmp_path)
    with lock_state(client._pattern_state_path):
        assert client.fetch_extra_patterns() == []
    assert calls == []
