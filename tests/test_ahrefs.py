"""Ahrefs (M4): вартість, бюджет, розбір відповіді, скор і плашки. Жодного реального запиту."""
import json
from datetime import datetime, timezone

from drophunter.ahrefs import client, conf
from drophunter.scoring import compute
from drophunter.settings_store import DEFAULTS

S = {k: v for k, v in DEFAULTS.items()}


def test_cost_minimum_and_batches():
    per = conf.row_cost()
    assert per == 25                                   # url1 dr1 rd5 rd_df5 bl1 linked1 kw1 traffic10
    assert conf.forecast(0) == 0
    assert conf.forecast(1) == 50                      # мінімум за запит
    assert conf.forecast(2) == 50
    assert conf.forecast(3) == 75
    assert conf.forecast(100) == 2500
    assert conf.forecast(101) == 2500 + 50             # друга пачка — знову мінімум 50


def test_affordable_respects_budget():
    assert conf.affordable(49) == 0
    assert conf.affordable(50) == 2
    assert conf.affordable(1000) == 40
    assert conf.affordable(2549) == 100
    assert conf.affordable(2550) == 102
    for b in (50, 77, 999, 2600, 10000):
        assert conf.forecast(conf.affordable(b)) <= b < conf.forecast(conf.affordable(b) + 1)


def test_request_body():
    body = client.request_body(["a.com", "b.pl"])
    assert body["targets"][0] == {"url": "a.com", "mode": "subdomains", "protocol": "both"}
    assert "domain_rating" in body["select"] and "refdomains_dofollow" in body["select"]


def reply(targets, code=200, units="75"):
    return client.Reply(code, json.dumps({"targets": targets}),
                        {"x-api-units-cost-total-actual": units, "x-api-units-cost-total": units, "x-api-cache": "miss"})


def test_parse_batch_matches_by_url_even_if_reordered():
    r = client.parse_batch(["a.com", "b.pl"], reply([
        {"url": "https://b.pl/", "domain_rating": 12}, {"url": "a.com", "domain_rating": 40}]))
    assert r.rows["a.com"]["domain_rating"] == 40 and r.rows["b.pl"]["domain_rating"] == 12
    assert r.units == 75 and r.error is None


def test_parse_batch_by_position_without_url():
    r = client.parse_batch(["a.com", "b.pl"], reply([{"domain_rating": 40}, {"domain_rating": 12}]))
    assert r.rows["b.pl"]["domain_rating"] == 12


def test_parse_batch_error():
    r = client.parse_batch(["a.com"], client.Reply(401, '{"error":"invalid api key"}', {}))
    assert r.error.startswith("HTTP 401") and "invalid api key" in r.error and not r.rows


NOW = datetime.now(timezone.utc)


def dom(**kw):
    base = {"max_dr": 20, "ah_fetched_at": NOW, "ah_dr": 35, "ah_refdomains": 200, "ah_refdomains_dofollow": 150,
            "ah_traffic": 50, "ah_linked_domains": 40, "networks": 2, "avail_status": "AVAILABLE",
            "prefilter_reasons": []}
    return {**base, **kw}


def test_good_drop_is_recommended():
    score, parts, badges, why = compute(dom(), S)
    assert 55 <= score <= 100
    assert badges == ["recommended"] and "ризиків не знайдено" in why["recommended"]
    assert sum(p["max"] for p in parts["parts"]) == 100


def test_linkfarm_is_risky_not_recommended():
    score, parts, badges, why = compute(dom(ah_linked_domains=5000), S)
    assert "risky" in badges and "recommended" not in badges and "лінкофарм" in why["risky"]
    assert parts["penalties"][0]["points"] == -20


def test_inflated_dr():
    _, _, badges, why = compute(dom(ah_dr=45, ah_refdomains=8, ah_refdomains_dofollow=6), S)
    assert "risky" in badges and "накрутка" in why["risky"]


def test_low_dofollow_share():
    _, _, badges, why = compute(dom(ah_refdomains=400, ah_refdomains_dofollow=40), S)
    assert "risky" in badges and "nofollow" in why["risky"]


def test_without_ahrefs_uses_csv_and_flags_little_data():
    score, parts, badges, _ = compute(dom(ah_fetched_at=None, ah_dr=None, max_dr=25), S)
    assert badges == ["little_data"] and parts["parts"][0]["value"] == "25"
    assert score < S["score.recommend_min"]


def test_soon_free_premium_template_badges():
    _, _, b1, why = compute(dom(avail_status="SOON_FREE", avail_expires_at=NOW), S)
    assert "soon_free" in b1 and "recommended" not in b1 and "watchlist" in why["soon_free"]
    _, _, b2, _ = compute(dom(avail_status="PREMIUM"), S)
    assert "premium" in b2 and "recommended" not in b2
    _, _, b3, _ = compute(dom(prefilter_reasons=["template|Polska Press"]), S)
    assert "template" in b3


def test_score_bounded():
    s_max, *_ = compute(dom(ah_dr=90, ah_refdomains=10**6, ah_refdomains_dofollow=10**6, ah_traffic=10**7,
                            networks=50), S)
    s_min, *_ = compute(dom(ah_dr=0, ah_refdomains=100, ah_refdomains_dofollow=1, ah_traffic=0, networks=0,
                            ah_linked_domains=10**5), S)
    assert s_max == 100 and s_min == 0
