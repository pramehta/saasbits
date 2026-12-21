"""Every word people see, from language files: saasbits/content/<language>/<namespace>.json.

A key is "<namespace>.<name>": "auth.login_title" is the "login_title" entry of content/en/auth.json. Placeholders
are written {name}; {brand} is always filled in with the product's name. A key missing from a language falls back to
English, and a key missing everywhere shows as the key itself (a test checks none is missing).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CONTENT = Path(__file__).parent / "content"
DEFAULT = "en"


class _Safe(dict):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


class Translations:
    def __init__(self, root: Path = CONTENT, extra: Path | None = None) -> None:
        self.root, self.extra = root, extra
        self.langs: dict[str, dict[str, str]] = {}
        for folder in sorted(p for p in root.iterdir() if p.is_dir()):
            self.langs[folder.name] = self._load(folder)
        if extra and extra.is_dir():  # a deployment's own wording, over the shipped one
            for folder in sorted(p for p in extra.iterdir() if p.is_dir()):
                self.langs.setdefault(folder.name, {}).update(self._load(folder))

    @staticmethod
    def _load(folder: Path) -> dict[str, str]:
        out: dict[str, str] = {}
        for f in sorted(folder.glob("*.json")):
            for key, value in json.loads(f.read_text(encoding="utf-8")).items():
                out[f"{f.stem}.{key}"] = value
        return out

    def codes(self) -> list[str]:
        return list(self.langs)

    def pick(self, *wanted: str | None, default: str = DEFAULT) -> str:
        for code in wanted:
            if not code:
                continue
            code = code.lower().split(";")[0].strip()
            if code in self.langs:
                return code
            base = code.split("-")[0]
            if base in self.langs:
                return base
        return default if default in self.langs else DEFAULT

    def get(self, lang: str, key: str, **places: Any) -> str:
        text = self.langs.get(lang, {}).get(key)
        if text is None:
            text = self.langs.get(DEFAULT, {}).get(key, key)
        return text.format_map(_Safe(places)) if places or "{" in text else text

    def has(self, key: str, lang: str = DEFAULT) -> bool:
        return key in self.langs.get(lang, {})


def from_header(header: str | None) -> list[str]:
    """Languages named in an Accept-Language header, best first."""
    items = []
    for part in (header or "").split(","):
        bits = part.strip().split(";q=")
        if not bits[0]:
            continue
        try:
            q = float(bits[1]) if len(bits) > 1 else 1.0
        except ValueError:
            q = 0.0
        items.append((q, bits[0].strip()))
    return [code for _q, code in sorted(items, key=lambda x: -x[0])]
