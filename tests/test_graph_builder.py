"""Testes unitários do construtor de grafo de infraestrutura."""
from app.graph.graph_builder import build_graph, _extract_host, _normalize_id
from app.schemas.threat_schema import (
    ThreatLookupResponse,
    MaliciousURL,
    CampaignInfo,
    InfrastructureDiscovery,
)


def test_extract_host_variants():
    assert _extract_host("http://evil.com/path") == "evil.com"
    assert _extract_host("https://sub.evil.com:8080/x") == "sub.evil.com"
    assert _extract_host("evil.com/path") == "evil.com"
    assert _extract_host("") == ""


def test_normalize_id_sanitizes_and_truncates():
    assert _normalize_id("domain", "evil.com") == "domain:evil.com"
    # ':' e '/' viram '_'
    assert _normalize_id("url", "http://a/b") == "url:http___a_b"
    # respeita max_len
    assert _normalize_id("hash", "x" * 100, max_len=10) == "hash:" + "x" * 10


def _sample_response() -> ThreatLookupResponse:
    return ThreatLookupResponse(
        query="evil.com",
        query_type="domain",
        malicious_urls=[
            MaliciousURL(
                url="http://evil.com/malware.exe",
                malware_family="Emotet",
                status="active",
                payload_hash="a" * 40,
            )
        ],
        campaigns=[
            CampaignInfo(family="Emotet", related_domains=["other.com", "evil.com"])
        ],
        infrastructure=InfrastructureDiscovery(ips=["1.2.3.4"]),
    )


def test_build_graph_nodes_and_edges():
    graph = build_graph(_sample_response())

    # raiz é o próprio domínio consultado
    assert graph.root_id == "domain:evil.com"

    node_ids = {n.id for n in graph.nodes}
    # raiz, url, hash, domínio relacionado e ip
    assert "domain:evil.com" in node_ids
    assert any(n.type == "url" for n in graph.nodes)
    assert any(n.type == "payload_hash" for n in graph.nodes)
    assert "domain:other.com" in node_ids          # relacionado incluído
    assert "ip:1.2.3.4" in node_ids

    relations = {e.relation for e in graph.edges}
    assert {"hosts", "serves", "related_to", "resolves_to"} <= relations


def test_build_graph_skips_self_reference_and_dedups():
    graph = build_graph(_sample_response())
    # o domínio raiz não deve aparecer duas vezes, mesmo estando em related_domains
    root_nodes = [n for n in graph.nodes if n.id == "domain:evil.com"]
    assert len(root_nodes) == 1


def test_build_graph_empty_response():
    graph = build_graph(ThreatLookupResponse(query="clean.com", query_type="domain"))
    # apenas o nó raiz, sem arestas
    assert len(graph.nodes) == 1
    assert graph.edges == []


def test_to_d3_and_cytoscape_shapes():
    graph = build_graph(_sample_response())
    d3 = graph.to_d3()
    assert "nodes" in d3 and "links" in d3
    cy = graph.to_cytoscape()
    assert "elements" in cy and "nodes" in cy["elements"]
