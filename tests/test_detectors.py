"""Testes dos motores de detecção de padrões e correlação."""
from app.services.pattern_detector import PatternDetector
from app.services.intel_correlator import IntelCorrelator
from app.schemas.threat_schema import (
    ThreatLookupResponse,
    MaliciousURL,
    CampaignInfo,
    InfrastructureDiscovery,
)


def test_pattern_detector_flags_infrastructure_reuse():
    resp = ThreatLookupResponse(
        query="host.com",
        query_type="domain",
        infrastructure=InfrastructureDiscovery(
            shared_hosts=["a", "b"], domains=["c", "d"]
        ),
    )
    result = PatternDetector.detect(resp)
    types = {p["type"] for p in result["patterns"]}
    assert "infrastructure_reuse" in types
    assert result["suspicion_score"] >= 30


def test_pattern_detector_multi_campaign_and_high_volume():
    resp = ThreatLookupResponse(
        query="host.com",
        query_type="domain",
        campaigns=[CampaignInfo(family=f"F{i}") for i in range(3)],
        malicious_urls=[MaliciousURL(url=f"http://x/{i}") for i in range(11)],
    )
    result = PatternDetector.detect(resp)
    types = {p["type"] for p in result["patterns"]}
    assert "multi_campaign" in types
    assert "high_volume" in types


def test_pattern_detector_dga_indicator():
    resp = ThreatLookupResponse(query="abcd1234.xyz98765.com", query_type="domain")
    result = PatternDetector.detect(resp)
    assert any(p["type"] == "dga_indicator" for p in result["patterns"])


def test_pattern_detector_score_capped_at_100():
    resp = ThreatLookupResponse(
        query="abcd1234.xyz98765.com",
        query_type="domain",
        infrastructure=InfrastructureDiscovery(shared_hosts=["a", "b", "c", "d", "e"]),
        campaigns=[CampaignInfo(family=f"F{i}") for i in range(3)],
        malicious_urls=[MaliciousURL(url=f"http://x/{i}") for i in range(11)],
    )
    result = PatternDetector.detect(resp)
    assert result["suspicion_score"] <= 100


def test_pattern_detector_clean_domain_has_no_patterns():
    resp = ThreatLookupResponse(query="clean.com", query_type="domain")
    result = PatternDetector.detect(resp)
    assert result["patterns"] == []
    assert result["suspicion_score"] == 0


def test_intel_correlator_dedups_and_excludes_query():
    resp = ThreatLookupResponse(
        query="evil.com",
        query_type="domain",
        campaigns=[
            CampaignInfo(
                family="Emotet",
                related_domains=["b.com", "a.com", "evil.com", "a.com"],
                payload_hashes=["h" * 40],
            )
        ],
        infrastructure=InfrastructureDiscovery(shared_hosts=["1.1.1.1"], domains=["x.com"]),
    )
    result = IntelCorrelator.correlate(resp)
    # domínio consultado excluído, resto ordenado e sem duplicatas
    assert result["related_domains"] == ["a.com", "b.com"]
    assert "1.1.1.1" in result["shared_infrastructure"]
    assert "x.com" in result["shared_infrastructure"]
    assert result["shared_payloads"][0]["family"] == "Emotet"
    assert "Emotet" in result["malware_families"]


def test_intel_correlator_empty_response():
    resp = ThreatLookupResponse(query="clean.com", query_type="domain")
    result = IntelCorrelator.correlate(resp)
    assert result["related_domains"] == []
    assert result["shared_infrastructure"] == []
    assert result["shared_payloads"] == []
