from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import re
import yaml

from app.models.detection import DetectionSignalType

_VALID_TYPES = {t.value for t in DetectionSignalType}


@dataclass(frozen=True)
class CompiledSignal:
    type: DetectionSignalType
    name: str | None       # only meaningful for type=header
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class FingerprintEntry:
    vendor_slug: str
    vendor_name: str
    criticality: str
    signals: tuple[CompiledSignal, ...]


def load_fingerprints(path: str | Path) -> list[FingerprintEntry]:
    raw = yaml.safe_load(Path(path).read_text())
    out: list[FingerprintEntry] = []
    for entry in raw:
        slug = entry["vendor_slug"]
        name = entry["vendor_name"]
        criticality = entry.get("criticality", "tier_3")

        signals: list[CompiledSignal] = []
        for s in entry.get("signals", []):
            t = s["type"]
            if t not in _VALID_TYPES:
                raise ValueError(f"unknown signal type {t!r} for vendor {slug}")
            if t == "header" and not s.get("name"):
                raise ValueError(f"header signal requires 'name' (vendor {slug})")
            signals.append(CompiledSignal(
                type=DetectionSignalType(t),
                name=(s.get("name") or "").lower() or None,
                pattern=re.compile(s["pattern"], re.IGNORECASE),
            ))
        if not signals:
            raise ValueError(f"vendor {slug} has no signals")
        out.append(FingerprintEntry(
            vendor_slug=slug,
            vendor_name=name,
            criticality=criticality,
            signals=tuple(signals),
        ))
    return out


_DEFAULT_PATH = Path(__file__).parent / "web_fingerprints.yaml"


def load_default() -> list[FingerprintEntry]:
    return load_fingerprints(_DEFAULT_PATH)
