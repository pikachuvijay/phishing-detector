"""Shared module metadata contracts and catalog definitions."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

ModuleStatus = Literal["ready", "planned", "degraded", "disabled"]


@dataclass(frozen=True)
class ModuleDescriptor:
    id: str
    name: str
    description: str
    status: ModuleStatus = "planned"
    route_prefix: str | None = None
    requires_approval: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return asdict(self)


PLANNED_MODULES: tuple[ModuleDescriptor, ...] = (
    ModuleDescriptor(
        id="qr",
        name="QR Code Phishing Detection",
        description="Decode QR payloads from images, expand shorteners safely, and inspect destination URLs.",
        status="ready",
        route_prefix="/api/modules/qr",
    ),
    ModuleDescriptor(
        id="email",
        name="Email Phishing Detection",
        description="Inspect MIME headers, SPF/DKIM/DMARC alignment, link mismatches, urgency cues, and attachments.",
        status="ready",
        route_prefix="/api/modules/email",
    ),
    ModuleDescriptor(
        id="domain_intel",
        name="Domain Intelligence & Typosquatting",
        description="Detect lookalike domains, homoglyphs, DNS/MX/SPF/DMARC health, and registration velocity.",
        status="planned",
        route_prefix="/api/modules/domain",
        requires_approval=("packages: dnspython, rapidfuzz",),
    ),
    ModuleDescriptor(
        id="visual_brand",
        name="Visual Brand Impersonation",
        description="Compare page screenshots and favicons against known brand visual fingerprints.",
        status="planned",
        route_prefix="/api/modules/visual",
        requires_approval=("packages: pillow, imagehash",),
    ),
    ModuleDescriptor(
        id="zero_day",
        name="Zero-Day Phishing Detection",
        description="Detect unseen attacks via out-of-distribution anomaly scoring and DOM evasion telemetry.",
        status="planned",
        route_prefix="/api/modules/zero-day",
    ),
    ModuleDescriptor(
        id="malicious_ads",
        name="Malicious Advertisement Detection",
        description="Classify malvertising creatives, redirect chains, and deceptive ad landing pages.",
        status="planned",
        route_prefix="/api/modules/malicious-ads",
    ),
    ModuleDescriptor(
        id="extension",
        name="Chrome Browser Protection Extension",
        description="Real-time MV3 browser protection backed by lightweight URL and DOM inspection endpoints.",
        status="ready",
        route_prefix="/api/extension",
    ),
)
