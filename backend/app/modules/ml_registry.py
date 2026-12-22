"""Optional ML model registry for modular detectors (isolated from core url/content models)."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import joblib

log = logging.getLogger("phishguard.modules.ml")


class ModuleModelRegistry:
    """Loads optional versioned module bundles from ``<models_dir>/modules/<module>/latest.json``."""

    def __init__(self, models_dir: Path):
        self.base_dir = Path(models_dir) / "modules"
        self.bundles: dict[str, dict] = {}
        self.versions: dict[str, str] = {}
        self.warnings: list[str] = []

    def load(self) -> None:
        self.bundles.clear()
        self.versions.clear()
        self.warnings.clear()
        if not self.base_dir.exists():
            return
        for mod_dir in sorted(p for p in self.base_dir.iterdir() if p.is_dir()):
            latest = mod_dir / "latest.json"
            if not latest.exists():
                continue
            try:
                version = json.loads(latest.read_text(encoding="utf-8"))["version"]
                model_path = mod_dir / version / "model.joblib"
                if not model_path.exists():
                    self.warnings.append(f"{mod_dir.name}: model.joblib missing in {version}")
                    continue
                self.bundles[mod_dir.name] = joblib.load(model_path)
                self.versions[mod_dir.name] = version
                log.info("loaded module model %s (%s)", mod_dir.name, version)
            except Exception as exc:  # noqa: BLE001
                self.warnings.append(f"{mod_dir.name}: failed to load ({type(exc).__name__})")

    def info(self) -> dict:
        return {
            "loaded": dict(self.versions),
            "warnings": list(self.warnings),
        }
