"""Testes do motor de pontuação de risco."""
from app.services.risk_scoring import RiskScoringService
from app.schemas.threat_schema import (
    ThreatLookupResponse,
    MaliciousURL,
    CampaignInfo,
    InfrastructureDiscovery,
)


def test_parse_date_valid_and_invalid():
    assert RiskScoringService._parse_date("2024-01-15 10:00:00") is not None
    assert RiskScoringService._parse_date("not-a-date") is None
    assert RiskScoringService._parse_date(None) is None


def test_clean_domain_is_low_risk():
    resp = ThreatLookupResponse(query="clean.com", query_type="domain")
    result = RiskScoringService.calculate(resp)
    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"
    assert result["factors"] == []


def test_url_count_and_active_malware_scored():
    resp = ThreatLookupResponse(
        query="bad.com",
        query_type="domain",
        malicious_urls=[
            MaliciousURL(url=f"http://bad.com/{i}", status="active") for i in range(4)
        ],
    )
    result = RiskScoringService.calculate(resp)
    names = {f["name"] for f in result["factors"]}
    assert "malicious_urls" in names
    assert "active_malware" in names
    assert result["risk_score"] > 0


def test_url_score_is_capped_at_40():
    resp = ThreatLookupResponse(
        query="bad.com",
        query_type="domain",
        malicious_urls=[MaliciousURL(url=f"http://bad.com/{i}") for i in range(50)],
    )
    result = RiskScoringService.calculate(resp)
    url_factor = next(f for f in result["factors"] if f["name"] == "malicious_urls")
    assert url_factor["score"] == 40


def test_campaign_duration_factor():
    resp = ThreatLookupResponse(
        query="bad.com",
        query_type="domain",
        campaigns=[CampaignInfo(family="X", first_seen="2024-01-01", last_seen="2024-04-01")],
    )
    result = RiskScoringService.calculate(resp)
    assert any(f["name"] == "campaign_duration" for f in result["factors"])


def test_high_risk_domain_levels_out():
    resp = ThreatLookupResponse(
        query="bad.com",
        query_type="domain",
        malicious_urls=[MaliciousURL(url=f"http://bad.com/{i}", status="active") for i in range(20)],
        infrastructure=InfrastructureDiscovery(shared_hosts=["a", "b", "c", "d", "e", "f"]),
        campaigns=[CampaignInfo(family="X", related_domains=[f"d{i}.com" for i in range(8)])],
    )
    result = RiskScoringService.calculate(resp)
    assert result["risk_score"] > 60
    assert result["risk_level"] == "high"
