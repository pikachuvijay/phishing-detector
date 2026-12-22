"""Fast-path URL evaluation for Chrome extension automatic webpage protection."""

from __future__ import annotations

import asyncio

from ...features import extract_url_features, parse
from ...security.ssrf import check_url, normalize_user_url
from ...services.decision import decide
from ...services.scanner import ModelNotReady, Scanner


async def check_extension_url(scanner: Scanner, raw_url: str, *, use_cache: bool = True) -> dict:
    if not scanner.registry.ready:
        raise ModelNotReady("; ".join(scanner.registry.warnings) or "Model not loaded.")

    url = normalize_user_url(raw_url)
    kw = {"allow_private": scanner.s.allow_private_targets}
    if scanner.resolver:
        kw["resolver"] = scanner.resolver
    target = await asyncio.to_thread(check_url, url, **kw)

    if use_cache and (hit := scanner.cache.get(url)):
        return {
            "url": url,
            "domain": hit.get("domain"),
            "verdict": hit["verdict"],
            "probability_phishing": hit["probability_phishing"],
            "risk_score": hit["risk_score"],
            "confidence": hit["confidence"],
            "reputable_domain": hit.get("reputable_domain", False),
            "signals": hit.get("signals", []),
            "explanations": hit.get("explanations", {}).get("url", []),
            "cached": True,
            "fast_path": False,
        }

    p = parse(url)
    reg = p.registered_domain
    url_feats = extract_url_features(url)
    p_url = scanner.registry.predict("url", url_feats)
    expl_url = scanner.registry.explain("url", url_feats, top=5)

    decision = decide(
        p_url=p_url,
        p_content=None,
        reputable=reg in scanner.registry.reputable,
        free_hosting=bool(url_feats["is_free_hosting"]),
        whois={"available": False},
        tls={"available": False, "error": "Skipped on fast path."} if target.scheme == "http" else {"available": True, "verified": True, "issuer": "HTTPS (not fetched on fast path)"},
        scheme=target.scheme,
        redirect_cross_domain=False,
        meta_refresh=False,
        html_feats=None,
        brand_outside_domain=bool(url_feats["brand_outside_domain"]),
        fetch_error=None,
        gsb={"status": "not_configured"},
        vt={"status": "not_configured"},
    )

    return {
        "url": url,
        "domain": reg,
        "verdict": decision["verdict"],
        "probability_phishing": decision["probability_phishing"],
        "risk_score": decision["risk_score"],
        "confidence": decision["confidence"],
        "reputable_domain": reg in scanner.registry.reputable,
        "signals": decision["signals"],
        "explanations": expl_url,
        "cached": False,
        "fast_path": True,
    }
