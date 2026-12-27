from app.agents.asset_inventory import build_inventory_report


def test_inventory_report_labels_sources_and_unverified_observations():
    output = {
        "target": "example.com",
        "addresses": ["192.0.2.10"],
        "subdomains": ["api.example.com"],
        "subdomain_sources": {
            "shodan_or_internetdb": ["api.example.com"],
            "certificate_transparency": ["api.example.com"],
        },
        "services": [
            {
                "ip": "192.0.2.10",
                "port": 443,
                "transport": "tcp",
                "product": "Example Server",
                "version": "1.0",
                "observed_at": "2026-12-01T10:00:00",
            }
        ],
        "technologies": ["Example Server", "<script>|*unsafe*"],
        "cloud_provider_hints": ["AWS"],
        "certificate_transparency": {
            "enabled": True,
            "source": "crt.sh",
            "records_matching_scope": 1,
        },
        "shodan": {
            "configured": True,
            "source": "shodan",
            "total_matches": 1,
        },
    }

    report = build_inventory_report(output, "2026-12-24T10:00:00+00:00")

    assert "**Collection time:** 2026-12-24T10:00:00+00:00" in report
    assert "Certificate Transparency" in report
    assert "historical certificate-log evidence" in report
    assert "not live-confirmed" in report
    assert "AWS" in report
    assert "<script>" not in report
    assert "\\|" in report
    assert "\\*unsafe\\*" in report
    assert "2026-12-01T10:00:00" in report


def test_inventory_report_handles_empty_enrichment():
    output = {
        "target": "example.com",
        "addresses": [],
        "subdomains": [],
        "subdomain_sources": {
            "shodan_or_internetdb": [],
            "certificate_transparency": [],
        },
        "services": [],
        "technologies": [],
        "cloud_provider_hints": [],
        "certificate_transparency": {"enabled": False},
        "shodan": {"configured": False},
    }

    report = build_inventory_report(output, "2026-12-24T10:00:00+00:00")

    assert "No address observations returned" in report
    assert "No passive subdomain observations returned" in report
    assert "No indexed service observations returned" in report
    assert "not evidence that assets do not exist" in report
