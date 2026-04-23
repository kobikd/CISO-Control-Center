import pytest
from app.scanning.prefix_rules import PREFIX_RULES, CPE_VENDOR_ALIASES


@pytest.mark.parametrize("ecosystem,name,expected_slug", [
    ("npm", "@aws-sdk/client-s3", "aws"),
    ("npm", "@okta/okta-sdk-nodejs", "okta"),
    ("npm", "@azure/identity", "microsoft"),
    ("npm", "@google-cloud/storage", "google"),
    ("pypi", "azure-identity", "microsoft"),
    ("pypi", "google-cloud-storage", "google"),
    ("maven", "com.amazonaws.services:sdk-core", "aws"),
    ("maven", "org.springframework.boot:spring-boot", "vmware"),
])
def test_prefix_rules_match(ecosystem, name, expected_slug):
    for eco, rx, slug in PREFIX_RULES:
        if eco == ecosystem and rx.match(name):
            assert slug == expected_slug
            return
    pytest.fail(f"no rule matched {ecosystem}:{name}")


def test_cpe_aliases():
    assert CPE_VENDOR_ALIASES["amazon"] == "aws"
    assert CPE_VENDOR_ALIASES["google_llc"] == "google"
    assert CPE_VENDOR_ALIASES["microsoft_corporation"] == "microsoft"
