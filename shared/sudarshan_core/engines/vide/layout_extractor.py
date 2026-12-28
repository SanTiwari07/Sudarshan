"""Extract a UIProfile from a decoded APK, from whichever source survives.

Three extraction paths, applied in order and merged, because no single one
covers the app shapes VIDE has to handle:

1. **Native resources** - ``res/layout/*.xml`` plus ``values/strings.xml`` and
   ``values/colors.xml``. The classic Android path.
2. **Web bundle** - ``assets/public/`` for a Capacitor/Cordova app, whose entire
   UI is an ``index.html`` plus a minified JS bundle and a CSS token file.
   ``res/layout`` in such an APK holds nothing but the bridge activity, so
   path 1 alone reports an app with no UI at all.
3. **DEX constant pool** - reached only when 1 and 2 come up empty, which is
   what a packed or obfuscated APK looks like. See :mod:`dex_strings`.

Path 3 is a fallback rather than an always-on source on purpose: the constant
pool of a normal app also holds library literals, and mixing those into a
profile that already has real UI text would dilute the string axis.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from html import unescape
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from sudarshan_core.engines.vide.dex_strings import mine_from_decode_dir
from sudarshan_core.engines.vide.fuzzy import as_displayed
from sudarshan_core.engines.vide.js_bundle import (
    MAX_BUNDLE_CHARS,
    SCRIPT_SUFFIXES,
    extract_ui_strings,
    plain_script,
    read_asset,
    split_scripts,
)
from sudarshan_core.engines.vide.relevance import keep_relevant
from sudarshan_core.engines.vide.ui_profile import UIProfile

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_VIEW_TAGS = frozenset(
    {
        "LinearLayout",
        "RelativeLayout",
        "FrameLayout",
        "ConstraintLayout",
        "ScrollView",
        "TextView",
        "EditText",
        "Button",
        "MaterialButton",
        "TextInputEditText",
        "ImageView",
        "WebView",
        "androidx.constraintlayout.widget.ConstraintLayout",
    }
)
_COLOR_HEX = re.compile(r"#[0-9A-Fa-f]{6,8}")
_BANKING_STRING_HINTS = re.compile(
    r"(upi|mpin|pin|otp|login|password|account|balance|transfer|ifsc|"
    r"customer\s*id|net\s*banking|yono|paytm|phonepe|gpay)",
    re.IGNORECASE,
)

# ── web bundle (Capacitor / Cordova / any WebView shell) ───────────────────

# Where a Capacitor build puts its web root, most specific first. ``assets/``
# itself is included so a Cordova-era or hand-rolled shell is still covered.
_WEB_ROOTS = ("public", "www")
_WEB_TEXT_SUFFIXES = (".html", ".htm", ".xhtml", ".css", *SCRIPT_SUFFIXES)
#: The Rust decoder writes no more than this, so for its output nothing is left
#: out: any lower limit is one that padding files could use up.
_MAX_WEB_BYTES = 256 * 1024 * 1024
#: Libraries bring dozens of layouts that sort before most app layouts.
_MAX_LAYOUT_FILES = 400

_HTML_TAG = re.compile(r"<[^<>]+>")
#: Any tag but these leaves the text around it on one line: "S<b>B</b>I" is "SBI".
_INLINE_TAG = re.compile(
    r"</?(?!(?:address|article|aside|audio|blockquote|body|br|button|canvas|center|dd|details|"
    r"dialog|dir|div|dl|dt|embed|fieldset|figcaption|figure|footer|form|frame|frameset|"
    r"h[1-6]|head|header|hgroup|hr|html|iframe|img|input|legend|li|link|main|menu|meta|nav|"
    r"object|ol|optgroup|option|p|picture|pre|script|search|section|select|style|summary|svg|"
    r"table|tbody|td|textarea|tfoot|th|thead|title|tr|ul|video|xmp)[\s/>])[a-z][^<>]*>",
    re.IGNORECASE,
)
# Visible text a WebView renders that is not a text node: placeholders, labels
# and submit captions all read as UI copy to a victim.
_HTML_TEXT_ATTR = re.compile(
    r"\b(?:placeholder|title|alt|aria-label|value|label)\s*=\s*"
    r"(?:\"([^\"]{3,80})\"|'([^']{3,80})'|([^\s\"'<>]{3,80}))",
    re.IGNORECASE,
)
_WS = re.compile(r"\s+")

# ``--color-primary: #005A9C`` / ``background: rgb(0, 90, 156)``. The CSS token
# file is where a modern banking app actually declares its brand palette.
_CSS_HEX = re.compile(r"#[0-9A-Fa-f]{8}\b|#[0-9A-Fa-f]{6}\b|#[0-9A-Fa-f]{3}\b")
_CSS_RGB = re.compile(
    r"rgba?\(\s*(\d{1,3})\s*[, ]\s*(\d{1,3})\s*[, ]\s*(\d{1,3})", re.IGNORECASE
)


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _parse_strings_xml(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    if not path.is_file():
        return mapping
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return mapping
    for child in root:
        if _local_tag(child.tag) != "string":
            continue
        name = child.attrib.get("name")
        if name and child.text:
            mapping[name] = as_displayed(child.text).strip()
    return mapping


def _parse_colors_xml(path: Path) -> List[str]:
    colors: List[str] = []
    if not path.is_file():
        return colors
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return colors
    for child in root:
        if _local_tag(child.tag) not in ("color", "item"):
            continue
        text = (child.text or "").strip()
        if text.startswith("#"):
            rgb = android_color_to_rgb_hex(text)
            if rgb:
                colors.append(rgb)
    return colors


def android_color_to_rgb_hex(value: str) -> Optional[str]:
    """
    Normalise an Android resource colour to ``#rrggbb``.

    Android writes alpha FIRST (``#ARGB`` / ``#AARRGGBB``); CSS writes it last.
    color_match.parse_hex follows CSS, so passing ``#FF6200EE`` (Material
    purple) through unchanged read it as orange ``#FF6200`` and "matched" a
    bank's orange brand colour at dE 3.2. Fully transparent colours carry no
    visible brand identity and are dropped.
    """
    digits = value.strip().lstrip("#").lower()
    if not digits or any(c not in "0123456789abcdef" for c in digits):
        return None
    if len(digits) == 4:          # #ARGB
        if digits[0] == "0":
            return None
        digits = digits[1:]
    elif len(digits) == 8:        # #AARRGGBB
        if digits[:2] == "00":
            return None
        digits = digits[2:]
    if len(digits) == 3:
        digits = "".join(c * 2 for c in digits)
    return f"#{digits}" if len(digits) == 6 else None


def _walk_layout(node: ET.Element, seq: List[str], strings: Set[str], string_table: dict[str, str]) -> None:
    tag = _local_tag(node.tag)
    if tag in _VIEW_TAGS or tag.endswith("Layout") or tag.endswith("View"):
        seq.append(tag)
    text = node.attrib.get(f"{_ANDROID_NS}text") or node.attrib.get("android:text")
    if text:
        if text.startswith("@string/"):
            key = text.split("/", 1)[-1]
            resolved = string_table.get(key, "")
            if resolved:
                strings.add(resolved)
        else:
            strings.add(text)
    hint = node.attrib.get(f"{_ANDROID_NS}hint") or node.attrib.get("android:hint")
    if hint and not hint.startswith("@"):
        strings.add(hint)
    content = node.attrib.get(f"{_ANDROID_NS}contentDescription")
    if content and not content.startswith("@"):
        strings.add(content)
    for child in node:
        _walk_layout(child, seq, strings, string_table)


def _expand_hex(digits: str) -> str:
    if len(digits) == 3:
        return "#" + "".join(c * 2 for c in digits)
    return "#" + digits[:6]


def extract_css_colors(text: str) -> List[str]:
    """Brand colours from a stylesheet or inline style blob, in source order.

    Declaration order is preserved because a token file leads with the brand
    colours and trails into state and neutral shades; sorting would throw that
    ranking away.
    """
    colors: List[str] = []
    for value in dict.fromkeys(_CSS_HEX.findall(text)):
        colors.append(_expand_hex(value[1:]).lower())
    for channels in dict.fromkeys(_CSS_RGB.findall(text)):
        try:
            rgb = [min(255, int(value)) for value in channels]
        except ValueError:
            continue
        colors.append("#{:02x}{:02x}{:02x}".format(*rgb))
    return list(dict.fromkeys(colors))


def extract_html_strings(html: str) -> List[str]:
    """Rendered text and visible attribute copy from an HTML document."""
    found: List[str] = []
    seen: Set[str] = set()

    def _add(value: str) -> None:
        text = _WS.sub(" ", as_displayed(unescape(value))).strip()
        if not (3 <= len(text) <= 80) or not re.search(r"[A-Za-z]{2,}", text):
            return
        key = text.lower()
        if key not in seen:
            seen.add(key)
            found.append(text)

    for match in _HTML_TEXT_ATTR.finditer(html):
        _add(next(filter(None, match.groups())))
    for text in dict.fromkeys((html, _INLINE_TAG.sub("", html))):
        for chunk in dict.fromkeys(_HTML_TAG.split(text)):
            _add(chunk)
    return found


def iter_web_asset_files(decode_dir: Path) -> Iterable[Tuple[Path, str]]:
    """Yield ``(path, kind)`` for each web-bundle file worth parsing.

    ``kind`` is one of ``html`` / ``js`` / ``css``. The usual web roots come
    first, but an app may load its pages from any folder in ``assets``, and give
    its own script the name of a framework one.
    """
    root = decode_dir / "assets"
    if not root.is_dir():
        return

    def usual_first(path: Path) -> Tuple[bool, Path]:
        return path.relative_to(root).parts[0] not in _WEB_ROOTS, path

    files = sorted(
        (path.stat().st_size, path) for path in root.rglob("*")
        if path.suffix.lower() in _WEB_TEXT_SUFFIXES
        and path.is_file()
    )
    # Smallest first, so that padding cannot use up what is left for the rest.
    chosen: List[Path] = []
    budget = _MAX_WEB_BYTES
    for size, path in files:
        if not size:
            continue
        budget -= min(size, MAX_BUNDLE_CHARS)
        if budget < 0:
            break
        chosen.append(path)
    for path in sorted(chosen, key=usual_first):
        suffix = path.suffix.lower()
        yield path, "css" if suffix == ".css" else ("js" if suffix in SCRIPT_SUFFIXES else "html")


def extract_web_bundle(decode_dir: Path) -> UIProfile:
    """
    UIProfile from a Capacitor/Cordova web bundle.

    Covers ``assets/public/index.html``, ``assets/public/assets/*.js`` and
    ``assets/public/assets/*.css`` - between them the complete UI of a hybrid
    banking app, none of which appears in ``res/``.
    """
    strings: List[str] = []
    colors: List[str] = []
    seen: Set[str] = set()

    def _add_strings(values: Iterable[str]) -> None:
        for value in values:
            key = value.strip().lower()
            if key and key not in seen:
                seen.add(key)
                strings.append(value.strip())

    for path, kind in iter_web_asset_files(decode_dir):
        text = read_asset(path)
        if kind == "html":
            markup, script = split_scripts(text)
            _add_strings(extract_html_strings(markup))
            _add_strings(extract_ui_strings(script))
            colors.extend(extract_css_colors(text))
        elif kind == "js":
            # The bundle is minified: labels survive as string/template
            # literals, which needs the quote-aware scanner, not a regex.
            _add_strings(extract_ui_strings(text))
            colors.extend(extract_css_colors(plain_script(text)))
        else:
            colors.extend(extract_css_colors(text))

    return UIProfile(
        source="web_bundle",
        strings=keep_relevant(strings),
        view_sequence=[],
        colors=list(dict.fromkeys(colors))[:40],
    )


def resource_colors(res: Path) -> List[str]:
    """Colours written in any resource file, in path order."""
    colors: Dict[str, None] = {}
    files = (p for p in res.rglob("*") if p.suffix.lower() == ".xml")
    for path in sorted(files, key=lambda p: p.parts):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        colors.update(dict.fromkeys(_COLOR_HEX.findall(text)))
    return list(colors)[:1000]


def layout_files(decode_dir: Path) -> List[Path]:
    """Every layout, the default ones first, then those for one screen or SDK."""
    folders = (decode_dir / "res").glob("layout*/*")
    found = (p for p in folders if p.suffix.lower() == ".xml")
    return sorted(found, key=lambda p: (len(p.parent.name), p.parts))[:_MAX_LAYOUT_FILES]


def extract_from_decode_dir(
    decode_dir: Path, colors_in_use: Optional[Sequence[str]] = None
) -> UIProfile:
    """
    Build a UIProfile from an apktool output directory.

    ``colors_in_use`` comes from ``native_static.decode``, which does not write
    every resource file. Without it the files are searched here.
    """
    if colors_in_use is None:
        colors_in_use = resource_colors(decode_dir / "res")
    res = decode_dir / "res"
    values = res / "values"
    string_table = _parse_strings_xml(values / "strings.xml")
    # Baselines are in English. A translation may add a missing label, but must
    # not replace the original, or any extra language would hide the UI text.
    english: Set[str] = set()
    for extra in sorted(res.glob("values-*/strings.xml")):
        translated = _parse_strings_xml(extra)
        if extra.parent.name.startswith(("values-en", "values-b+en")):
            english.update(translated.values())
        string_table = {**translated, **string_table}

    colors: List[str] = []
    colors.extend(_parse_colors_xml(values / "colors.xml"))
    for extra in sorted(res.glob("values-*/colors.xml")):
        colors.extend(_parse_colors_xml(extra))

    seq: List[str] = []
    strings: Set[str] = set(string_table.values()) | english
    for layout_file in layout_files(decode_dir):
        try:
            root = ET.parse(layout_file).getroot()
            _walk_layout(root, seq, strings, string_table)
        except (ET.ParseError, OSError):
            continue

    colors.extend(filter(None, map(android_color_to_rgb_hex, colors_in_use)))

    asset_hashes: List[str] = []
    for drawable in (res / "drawable", res / "drawable-hdpi", res / "mipmap-hdpi"):
        if not drawable.is_dir():
            continue
        images = (p for p in drawable.glob("*") if p.suffix.lower() in (".png", ".webp", ".jpg"))
        for img in sorted(images)[:15]:
            try:
                digest = hashlib.sha256(img.read_bytes()).hexdigest()
                asset_hashes.append(digest[:16])
            except OSError:
                pass

    filtered_strings = keep_relevant(sorted(
        s for s in strings if len(s) >= 3 and (_BANKING_STRING_HINTS.search(s) or len(s) <= 64)
    ))

    # Ordered colour list: native `colors.xml` first (it is the app's own
    # declaration), then the web palette. `dict.fromkeys` keeps first-seen
    # order, which the brand comparer treats as significance ranking.
    native_colors = list(dict.fromkeys(c.lower() for c in colors))
    source = "apktool_layout"

    web = extract_web_bundle(decode_dir)
    if web.strings or web.colors:
        filtered_strings = keep_relevant(filtered_strings + web.strings)
        native_colors = list(dict.fromkeys(native_colors + web.colors))
        source = "apktool_layout+web_bundle" if seq else "web_bundle"

    # Packed or obfuscated: nothing decoded, nothing bundled. The literals a
    # user reads are still in the DEX constant pool.
    if not filtered_strings:
        mined = mine_from_decode_dir(decode_dir)
        if mined:
            filtered_strings = mined
            source = "dex_constant_pool"

    return UIProfile(
        source=source,
        strings=filtered_strings,
        view_sequence=seq[:200],
        colors=native_colors[:40],
        asset_hashes=asset_hashes[:20],
    )
