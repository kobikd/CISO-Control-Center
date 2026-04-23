import re

# (ecosystem, regex, vendor_slug)
PREFIX_RULES: list[tuple[str, "re.Pattern[str]", str]] = [
    ("npm",   re.compile(r"^@aws-sdk/"),                 "aws"),
    ("npm",   re.compile(r"^@okta/"),                    "okta"),
    ("npm",   re.compile(r"^@azure/"),                   "microsoft"),
    ("npm",   re.compile(r"^@google-cloud/"),            "google"),
    ("pypi",  re.compile(r"^azure-"),                    "microsoft"),
    ("pypi",  re.compile(r"^google-cloud-"),             "google"),
    ("maven", re.compile(r"^com\.amazonaws(\.|:)"),      "aws"),
    ("maven", re.compile(r"^com\.google\.cloud(\.|:)"),  "google"),
    ("maven", re.compile(r"^org\.springframework(\.|:)"),"vmware"),
]

CPE_VENDOR_ALIASES: dict[str, str] = {
    "amazon": "aws",
    "amazon_web_services": "aws",
    "google_llc": "google",
    "microsoft_corporation": "microsoft",
}
