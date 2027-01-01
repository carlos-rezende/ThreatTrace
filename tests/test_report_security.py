"""Regressão: filename seguro e PDF que não quebra com markup na consulta."""
from app.api.routes import _safe_filename_part
from app.schemas.threat_schema import InfrastructureDiscovery, ThreatLookupResponse
from app.utils.report_generator import ReportGenerator


def test_safe_filename_strips_unsafe_chars():
    assert _safe_filename_part('a b/c"..exe') == "abc..exe"
    assert _safe_filename_part("") == "report"
    assert _safe_filename_part("例え") == "report"


def test_pdf_handles_markup_in_query():
    resp = ThreatLookupResponse(
        query="<b>evil</b> & <script>",
        query_type="domain",
        infrastructure=InfrastructureDiscovery(domains=["<x>&.com"]),
    )
    pdf = ReportGenerator.to_pdf(resp)
    assert pdf[:4] == b"%PDF"
