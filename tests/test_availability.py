"""Перевірка доступності на реальних відповідях реєстрів (tests/fixtures/availability).

Мережа підмінена фейком: жодного запиту в інтернет.
"""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from drophunter.availability import rules
from drophunter.availability.base import AVAILABLE, PREMIUM, RESERVED, SOON_FREE, TAKEN, UNKNOWN, Deferred
from drophunter.availability.checker import Checker, classify_whois
from drophunter.availability.limiter import ServiceRegistry, TokenBucket, parse_retry_after
from drophunter.availability.net import HttpReply, rdap_summary, whois_statuses

FREE = "zzqx-drophunter-test-8842"


@pytest.fixture
def fx(fixtures_dir):
    d = fixtures_dir / "availability"
    return lambda name: (d / name).read_text(encoding="utf-8")


class FakeNet:
    """http: {url: (code, text, headers)}; whois: {(server, query): text або Exception}."""

    def __init__(self, http=None, whois=None):
        self.http, self.whois_map, self.calls = http or {}, whois or {}, []

    async def get(self, url):
        self.calls.append(url)
        v = self.http.get(url)
        if v is None:
            return HttpReply(404, '{"errorCode":404}', {})
        if isinstance(v, list):  # послідовність відповідей
            v = v.pop(0) if len(v) > 1 else v[0]
        if isinstance(v, Exception):
            raise v
        code, text, headers = v
        return HttpReply(code, text, headers)

    async def whois(self, server, query):
        self.calls.append(f"whois://{server}/{query}")
        v = self.whois_map.get((server, query))
        if v is None:
            raise ConnectionError("no fixture")
        if isinstance(v, Exception):
            raise v
        return v


class FakeBootstrap:
    def __init__(self, rdap=None, whois=None):
        self.rdap, self.whois = rdap or {}, whois or {}

    async def rdap_base(self, tld):
        return self.rdap.get(tld)

    async def whois_server(self, tld):
        return self.whois.get(tld)


def run(net, name, suffix, dns_state="NXDOMAIN", boot=None, registry=None):
    checker = Checker(net, registry or ServiceRegistry(None), boot or FakeBootstrap(), max_wait=5, attempts=2)
    return asyncio.run(checker.check(name, suffix, dns_state))


VS = "https://rdap.verisign.com/com/v1/domain/"
NASK = "https://rdap.dns.pl/domain/"


# ---------- .com / .net (Verisign) ----------

def test_com_free(fx):
    r = run(FakeNet({VS + f"{FREE}.com": (404, fx("com_free.json"), {})}), f"{FREE}.com", "com")
    assert r.status == AVAILABLE and r.source == "verisign"


def test_com_client_hold_is_taken_not_free(fx):
    # netdna-ssl.com: NXDOMAIN у DNS, але зареєстрований (client hold, до 2028)
    r = run(FakeNet({VS + "netdna-ssl.com": (200, fx("com_taken_hold.json"), {})}), "netdna-ssl.com", "com")
    assert r.status == TAKEN
    assert "client hold" in r.registry_status
    assert r.expires_at and r.expires_at.year == 2028
    assert "з DNS" in r.detail


def test_com_pending_delete_is_soon_free():
    body = '{"status":["pending delete"],"events":[{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00Z"}]}'
    r = run(FakeNet({VS + "dying.com": (200, body, {})}), "dying.com", "com")
    assert r.status == SOON_FREE


def test_com_expired_is_soon_free():
    past = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = f'{{"status":["client hold"],"events":[{{"eventAction":"expiration","eventDate":"{past}"}}]}}'
    r = run(FakeNet({VS + "lapsed.com": (200, body, {})}), "lapsed.com", "com")
    assert r.status == SOON_FREE


# ---------- .pl (NASK) ----------

def pl_free_whois(fx, name):
    return fx("whois_pl_free.txt").replace("zzqx-drophunter-test-8842.pl", name)


def test_pl_free(fx):
    name = f"{FREE}.pl"
    net = FakeNet({NASK + name: (404, fx("pl_free.json"), {})}, {("whois.dns.pl", name): fx("whois_pl_free.txt")})
    r = run(net, name, "pl")
    assert r.status == AVAILABLE and r.source == "nask_rdap+whois:whois.dns.pl"


def test_pl_under_dispute_is_not_free(fx):
    """mi-home.pl: RDAP 404, WHOIS «No information available» + «The domain name is under dispute»."""
    net = FakeNet({NASK + "mi-home.pl": (404, fx("pl_free.json"), {})},
                  {("whois.dns.pl", "mi-home.pl"): fx("whois_pl_dispute.txt")})
    r = run(net, "mi-home.pl", "pl")
    assert r.status == RESERVED and "under dispute" in r.detail


def test_pl_free_with_unknown_note_is_unknown(fx):
    text = pl_free_whois(fx, "x-shop.pl").replace("WHOIS database responses", "Some new registry note\n\nWHOIS database responses")
    net = FakeNet({NASK + "x-shop.pl": (404, fx("pl_free.json"), {})}, {("whois.dns.pl", "x-shop.pl"): text})
    r = run(net, "x-shop.pl", "pl")
    assert r.status == UNKNOWN and "Some new registry note" in r.detail


def test_pl_name_with_option_word_is_still_free(fx):
    net = FakeNet({NASK + "options.pl": (404, fx("pl_free.json"), {})},
                  {("whois.dns.pl", "options.pl"): pl_free_whois(fx, "options.pl")})
    assert run(net, "options.pl", "pl").status == AVAILABLE


def test_pl_whois_down_is_unknown(fx):
    net = FakeNet({NASK + "y-shop.pl": (404, fx("pl_free.json"), {})})
    assert run(net, "y-shop.pl", "pl").status == UNKNOWN


def test_pl_registered_but_not_in_dns_is_soon_free(fx):
    r = run(FakeNet({NASK + "fdn.pl": (200, fx("pl_taken_nxdomain.json"), {})}), "fdn.pl", "pl", "NXDOMAIN")
    assert r.status == SOON_FREE
    assert r.expires_at is not None


def test_pl_without_dns_but_paid_for_long_is_taken():
    far = (datetime.now(timezone.utc) + timedelta(days=300)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = f'{{"events":[{{"eventAction":"expiration","eventDate":"{far}"}}]}}'
    r = run(FakeNet({NASK + "parked.pl": (200, body, {})}), "parked.pl", "pl", "NXDOMAIN")
    assert r.status == TAKEN and "без DNS" in r.detail


def test_pl_registered_and_alive_dns_is_taken(fx):
    r = run(FakeNet({NASK + "fdn.pl": (200, fx("pl_taken_nxdomain.json"), {})}), "fdn.pl", "pl", "SERVFAIL")
    assert r.status == TAKEN


def test_compl_uses_pl_rule_and_no_ns_needs_no_request():
    net = FakeNet()
    r = run(net, "shop.com.pl", "com.pl", "NO_NS")
    assert r.status == TAKEN and r.source == "dns" and net.calls == []


# ---------- .tv: RDAP 404 ще не означає «вільний» ----------

TV = "https://rdap.nic.tv/domain/"


def test_tv_reserved_caught_by_whois(fx):
    net = FakeNet({TV + "aux.tv": (404, fx("tv_free.json"), {})},
                  {("whois.nic.tv", "aux.tv"): fx("whois_tv_reserved.txt")})
    r = run(net, "aux.tv", "tv")
    assert r.status == RESERVED


def test_tv_free_confirmed_by_whois(fx):
    name = f"{FREE}.tv"
    net = FakeNet({TV + name: (404, fx("tv_free.json"), {})}, {("whois.nic.tv", name): fx("whois_tv_free.txt")})
    assert run(net, name, "tv").status == AVAILABLE


def test_tv_short_free_name_is_premium(fx):
    net = FakeNet({TV + "abc.tv": (404, fx("tv_free.json"), {})}, {("whois.nic.tv", "abc.tv"): fx("whois_tv_free.txt")})
    r = run(net, "abc.tv", "tv")
    assert r.status == PREMIUM


def test_tv_whois_down_gives_unknown_not_free(fx):
    net = FakeNet({TV + "x-site.tv": (404, fx("tv_free.json"), {})})  # whois без фікстури → помилка
    assert run(net, "x-site.tv", "tv").status == UNKNOWN


# ---------- зони лише з WHOIS ----------

@pytest.mark.parametrize("zone,server,free_fx,taken_name,taken_fx", [
    ("io", "whois.nic.io", "whois_io_free.txt", "nofile.io", "whois_io_taken.txt"),
    ("co", "whois.registry.co", "whois_co_free.txt", "ello.co", "whois_co_taken.txt"),
    ("eu", "whois.eu", "whois_eu_free.txt", "google.eu", "whois_eu_taken.txt"),
])
def test_whois_zones(fx, zone, server, free_fx, taken_name, taken_fx):
    free = f"{FREE}.{zone}"
    net = FakeNet(whois={(server, free): fx(free_fx), (server, taken_name): fx(taken_fx)})
    assert run(net, free, zone).status == AVAILABLE
    assert run(net, taken_name, zone).status == TAKEN


def test_me_free(fx):
    net = FakeNet(whois={("whois.nic.me", f"{FREE}.me"): fx("whois_me_free.txt")})
    assert run(net, f"{FREE}.me", "me").status == AVAILABLE


def test_io_hold_explained(fx):
    st, detail = classify_whois(fx("whois_io_taken.txt"), rules.zone_rule("io").whois_patterns)
    assert st == TAKEN and "server hold" in detail


def test_unrecognized_whois_is_unknown():
    st, _ = classify_whois("Something weird happened", rules.zone_rule("io").whois_patterns)
    assert st == UNKNOWN


# ---------- загальні gTLD через IANA ----------

def test_generic_gtld_404_confirmed(fx):
    boot = FakeBootstrap({"org": "https://rdap.publicinterestregistry.org/rdap/"},
                         {"org": "whois.publicinterestregistry.org"})
    name = f"{FREE}.org"
    net = FakeNet({f"https://rdap.publicinterestregistry.org/rdap/domain/{name}": (404, fx("org_free.json"), {})},
                  {("whois.publicinterestregistry.org", name): "NOT FOUND\n>>> Last update <<<"})
    assert run(net, name, "org", boot=boot).status == AVAILABLE


def test_org_hold_taken(fx):
    boot = FakeBootstrap({"org": "https://rdap.publicinterestregistry.org/rdap/"})
    net = FakeNet({"https://rdap.publicinterestregistry.org/rdap/domain/gtugs.org": (200, fx("org_taken.json"), {})})
    assert run(net, "gtugs.org", "org", boot=boot).status == TAKEN


def test_cctld_without_rdap_or_rules_is_unknown():
    r = run(FakeNet(), "something.ru", "ru", boot=FakeBootstrap())
    assert r.status == UNKNOWN and "config/availability.yaml" in r.detail


# ---------- ліміти ----------

def test_429_then_ok_retries_with_short_retry_after(fx):
    url = VS + f"{FREE}.com"
    net = FakeNet({url: [(429, "", {"retry-after": "0"}), (404, fx("com_free.json"), {})]})
    assert run(net, f"{FREE}.com", "com").status == AVAILABLE
    assert net.calls.count(url) == 2


def test_long_429_defers_instead_of_guessing():
    net = FakeNet({VS + "slow.com": (429, "", {"retry-after": "3600"})})
    with pytest.raises(Deferred):
        run(net, "slow.com", "com")


def test_server_errors_give_unknown():
    net = FakeNet({VS + "boom.com": (502, "bad gateway", {})})
    assert run(net, "boom.com", "com").status == UNKNOWN


def test_breaker_trips_after_failures():
    reg = ServiceRegistry(None)
    svc = reg.get("verisign", "verisign")
    for _ in range(int(svc.cfg["trip_after"])):
        svc.on_fail("timeout")
    assert svc.paused_for() > 0
    svc.on_ok()
    assert svc.paused_for() == 0


def test_retry_after_parsing():
    assert parse_retry_after("120") == 120
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert parse_retry_after("Thu, 01 Jan 2026 00:01:00 GMT", now) == 60
    assert parse_retry_after("garbage") is None


def test_token_bucket_rate():
    t = [0.0]
    b = TokenBucket(rate=2, burst=1, clock=lambda: t[0])

    async def go():
        await b.acquire()          # перший — одразу
        assert b.tokens < 1
        t[0] += 0.5                # за 0.5 с при 2/с набігає 1 токен
        await b.acquire()
    asyncio.run(go())


# ---------- розбір ----------

def test_rdap_summary(fx):
    import json
    st, exp = rdap_summary(json.loads(fx("com_taken_ok.json")))
    assert "client delete prohibited" in st and exp.year == 2028


def test_whois_status_camelcase(fx):
    assert "client hold" in whois_statuses(fx("whois_co_taken.txt"))


# ---------- Dynadot (реєстратор) ----------

def test_dynadot_interpret_only_trusts_registry_answers():
    from drophunter.availability import dynadot
    raw = "{}"
    assert dynadot.interpret({"available": "yes", "source": "registry", "confidence": "high"}, raw).final.status == AVAILABLE
    assert dynadot.interpret({"available": True, "premium": "yes", "source": "registry"}, raw).final.status == "PREMIUM"
    # звичайна відповідь без source (параметр timeout недоступний) — теж від реєстру
    assert dynadot.interpret({"domain_name": "a.pl", "available": "Yes"}, raw).final.status == AVAILABLE
    assert dynadot.interpret({"available": "No"}, raw).fallback.status == "TAKEN"
    assert dynadot.interpret({"details_error_message": "Registry connection busy"}, raw).final is None
    # з кешу або непевно — не «вільний», а запит до реєстру зони
    assert dynadot.interpret({"available": "yes", "source": "cache"}, raw).final is None
    assert dynadot.interpret({"available": "yes", "source": "registry", "confidence": "low"}, raw).final is None
    taken = dynadot.interpret({"available": "no", "source": "registry"}, raw)
    assert taken.final is None and taken.fallback.status == "TAKEN"
    # зона, якої Dynadot не продає / помилка
    assert dynadot.interpret({"available": "no", "details_error_message": "unsupported tld"}, raw).fallback is None
    assert dynadot.interpret(None, raw).final is None
    found = dynadot.parse('{"code":200,"data":{"domain_result_list":[{"domain_name":"A.pl","available":"yes"}]}}')
    assert "a.pl" in found
