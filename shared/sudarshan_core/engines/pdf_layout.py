"""
SUDARSHAN - PDF report layout
=============================
Draws a normalised ``ReportData`` as a PDF. It reads values and never makes
them: no score, status, technique or finding is computed or assumed here, and a
section with nothing recorded says so or is left out.

The order is the order a reader needs it. Page 1 carries the verdict, the
reasons, what to do and what the app looks like. The working, the evidence and
the document control follow. Sections flow into each other, so a page is never
left half empty to start the next one.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import re
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    Image,
    KeepTogether,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from sudarshan_core import brand as BRAND
from sudarshan_core.engines import report_theme as THEME

logger = logging.getLogger(__name__)

DOCUMENT_CLASSIFICATION = "Confidential, TLP:AMBER"

PAGE_W, PAGE_H = A4
MARGIN = 48.0
WIDTH = PAGE_W - 2 * MARGIN
BANNER_H = 74.0

NAVY = colors.HexColor("#0d2546")
BLUE = colors.HexColor("#173f75")
SAFFRON = colors.HexColor("#e8741e")
INK = colors.HexColor("#0f172a")
BODY = colors.HexColor("#334155")
MUTED = colors.HexColor("#5b6b80")
RULE = colors.HexColor("#d5dce6")
TRACK = colors.HexColor("#e8edf4")

# The interface's band colours: a fill for bars, a tint, and an ink for words.
BAND_COLOURS = {
    "safe": ("#059669", "#d1fae5", "#047857"),
    "suspicious": ("#7c3aed", "#ede9fe", "#5b21b6"),
    "high": ("#f97316", "#ffedd5", "#c2410c"),
    "critical": ("#dc2626", "#fee2e2", "#b91c1c"),
    "neutral": ("#64748b", "#e2e8f0", "#334155"),
}

# Same limits as risk_engine: up to 30, up to 60, up to 89, above 89.
BANDS = (
    ("safe", "Safe", 0, 30, "0 to 30"),
    ("suspicious", "Suspicious", 30, 60, "31 to 60"),
    ("high", "High risk", 60, 89, "61 to 89"),
    ("critical", "Critical", 89, 100, "90+"),
)


# ---------------------------------------------------------------------------
# Type
# ---------------------------------------------------------------------------

class _Fonts:
    regular = "Helvetica"
    bold = "Helvetica-Bold"
    mono = "Courier"
    glyphs: Optional[set] = None


def _load_fonts() -> None:
    """Register the interface's typeface, or stay on the built-in one."""
    if _Fonts.glyphs is not None:
        return
    folder = Path(BRAND.__file__).resolve().parent / "fonts"
    files = {
        "SudarshanSans": "IBMPlexSans-Regular.ttf",
        "SudarshanSans-Bold": "IBMPlexSans-SemiBold.ttf",
        "SudarshanMono": "IBMPlexMono-Regular.ttf",
    }
    try:
        glyphs = None
        for name, filename in files.items():
            font = TTFont(name, str(folder / filename))
            pdfmetrics.registerFont(font)
            known = set(font.face.charToGlyph)
            glyphs = known if glyphs is None else glyphs & known
        pdfmetrics.registerFontFamily(
            "SudarshanSans", normal="SudarshanSans", bold="SudarshanSans-Bold",
            italic="SudarshanSans", boldItalic="SudarshanSans-Bold")
    except Exception as exc:  # noqa: BLE001 - a font must never stop an export
        logger.warning("[PDF] Report fonts unavailable, using built-in type: %s", exc)
        _Fonts.glyphs = set(range(32, 127)) | set(range(161, 256)) | {0x2022, 0x201C, 0x201D, 0x2019}
        return
    _Fonts.regular, _Fonts.bold, _Fonts.mono = files.keys()
    _Fonts.glyphs = glyphs


def _plain(value: Any) -> str:
    """Text the report typeface can draw. A missing glyph would print as a box."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value if value is not None else ""))
    for old, new in (("\u2206", "Delta "), ("\u0394", "Delta "), ("\u00a0", " "), ("\u2011", "-"), ("\u200b", "")):
        text = text.replace(old, new)
    glyphs = _Fonts.glyphs or set()
    return "".join(c if ord(c) in glyphs else "?" for c in text)


def _esc(value: Any) -> str:
    return _plain(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _join(items: Sequence[str]) -> str:
    items = list(items)
    if len(items) < 2:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


# ---------------------------------------------------------------------------
# What may be said about a case
#
# The same rules as frontend/src/lib/caseFacts.ts, so the screen and the paper
# cannot disagree. Each sentence depends on a field the engine filled in.
# ---------------------------------------------------------------------------

_NOT_AI = re.compile(
    r"deterministic|bypass|api key|auth_failed|invalid_argument|providers? failed|quota|not available",
    re.IGNORECASE)


_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]*://[^\s<>\"|]+", re.IGNORECASE)


class CaseFacts:
    def __init__(self, data: Any):
        self.data = data
        self.raw = _dict(getattr(data, "raw", None))
        self.breakdown = _dict(self.raw.get("frs_breakdown"))
        self.dynamic = _dict(self.raw.get("dynamic_result") or self.raw.get("dynamic_analysis"))
        self.vide = _dict(self.raw.get("vide"))
        self.score = _num(data.final_risk_score.value)
        self.base = _num(data.base_score.value)
        self.band_key = THEME.band_key(str(data.risk_band.value or ""))
        # The engine sets one flag for reading, receiving or sending texts. An
        # app that can only send them must not be said to read them.
        asked = " ".join(map(str, _list(self.raw.get("all_permissions"))))
        self.texts = bool(self.raw.get("has_sms_read_write"))
        self.reads_texts = self.texts and ("SEND_SMS" not in asked or "READ_SMS" in asked or "RECEIVE_SMS" in asked)

    @property
    def lookalike(self) -> Optional[Dict[str, Any]]:
        compare = _dict(self.vide.get("vide_compare"))
        if not (self.vide.get("visual_impersonation_detected") or compare.get("detected")):
            return None
        baseline = self.vide.get("matched_baseline")
        app = (self.data.vide_institution
               or (baseline.get("display_name") if isinstance(baseline, dict) else baseline)
               or "a bank app")
        bank = (_dict(baseline).get("bank")
                or _dict(self.vide.get("corpus_compare")).get("bank") or "")
        return {"app": str(app), "bank": str(bank),
                "percent": round(_num(self.data.vide_similarity.value) * 100)}

    @property
    def family(self) -> Optional[str]:
        name = str(self.data.family_classification.value or "")
        return None if name in ("", "Unknown", "None") else name

    @property
    def abilities(self) -> List[str]:
        out = []
        if self.raw.get("has_accessibility_abuse"):
            out.append("control the screen through accessibility")
        if self.texts:
            out.append("read text messages, including one-time passwords" if self.reads_texts
                       else "send text messages")
        if self.raw.get("has_system_alert_window"):
            out.append("draw its own screens over other apps")
        return out

    @property
    def blocks(self) -> bool:
        return self.band_key in ("high", "critical")

    def headline(self) -> str:
        copy, family, can = self.lookalike, self.family, self.abilities
        if copy:
            return (f"This app copies the screens of {copy['app']}. Unless the bank published it, "
                    "treat it as a fake banking app and block it.")
        if self.blocks:
            if family:
                return (f"This app matches the {family} malware family. Block it and check any device "
                        "it is installed on.")
            if can:
                return f"This app can {_join(can)}. Block it until an analyst has reviewed it."
            return "This app scored high enough to block. Review the evidence in this report before allowing it."
        if self.band_key == "suspicious":
            if can:
                return f"This app can {_join(can)}. That may be legitimate, so review it before trusting it."
            return "Some of what this app does needs a closer look. Review the evidence before trusting it."
        if self.band_key == "safe":
            return "Nothing in this analysis points to banking malware."
        return "This app has been scored. The evidence is in this report."

    def reasons(self) -> List[Tuple[str, str]]:
        d = self.data
        out: List[Tuple[str, str]] = []
        copy = self.lookalike
        if copy:
            detail = f"{copy['percent']}% match overall" if copy["percent"] else "How closely was not recorded"
            if d.vide_jaccard or d.vide_viewtree or d.vide_color:
                detail += (f": wording {d.vide_jaccard * 100:.0f}%, layout {d.vide_viewtree * 100:.0f}%, "
                           f"colours {d.vide_color * 100:.0f}%")
            out.append((f"Copies the screens of {copy['app']}", detail + "."))
        if self.family:
            rule = str(d.matched_rule.value or "")
            out.append((f"Matches the {self.family} malware family", "" if rule.startswith("No ") else rule))
        if d.vt_total_engines.value and d.vt_malicious_count.value:
            out.append((f"{d.vt_malicious_count.value} of {d.vt_total_engines.value} antivirus engines "
                        "flag this file", "Reported by VirusTotal."))
        if self.raw.get("has_accessibility_abuse"):
            out.append(("Asks for accessibility control",
                        "This lets an app read the screen and press buttons for the user."))
        if self.reads_texts:
            out.append(("Asks to read text messages", "Bank one-time passwords arrive by text message."))
        elif self.texts:
            out.append(("Asks to send text messages", "Texts can be sent without the user, at their cost."))
        if self.raw.get("has_system_alert_window"):
            out.append(("Asks to draw over other apps",
                        "This is how a fake login screen is placed on top of a real bank app."))
        if self.raw.get("targets_indian_banks"):
            out.append(("Contains the names of Indian banking apps", ""))
        if self.breakdown.get("concealed_payload"):
            out.append(("Hides code inside the file", "The hidden part cannot be read until the app unpacks it."))
        return out + self.stages()

    def stages(self) -> List[Tuple[str, str]]:
        """Fraud steps the engine recorded while the app ran."""
        out = []
        for stage in self.data.workflow_stages:
            if not isinstance(stage, dict) or stage.get("is_precondition"):
                continue
            label = str(stage.get("label") or stage.get("stage_name") or stage.get("name") or "").strip()
            if not label or re.search(r"network (connection|communication)", label, re.IGNORECASE):
                continue
            out.append((label, str(stage.get("description") or stage.get("detail") or "")))
        return out

    def not_found(self) -> List[str]:
        out = []
        if not self.raw.get("has_accessibility_abuse"):
            out.append("accessibility control")
        if not self.texts:
            out.append("text message access")
        if not self.raw.get("has_system_alert_window"):
            out.append("drawing over other apps")
        if not self.family:
            out.append("a known malware family")
        if self.breakdown and not self.breakdown.get("concealed_payload"):
            out.append("hidden code")
        return out

    def next_steps(self) -> List[str]:
        out = []
        copy = self.lookalike
        if self.blocks:
            out.append("Block this app on managed devices.")
        if copy:
            out.append(f"Ask {copy['bank'] or copy['app']} whether they published this file.")
            out.append("If they did not, report it to CERT-In and ask for it to be taken down.")
        if self.band_key != "safe" and (self.reads_texts or self.raw.get("has_accessibility_abuse")):
            out.append("Reset banking credentials on any device where it was installed.")
        if not self.data.dynamic_ran:
            out.append("Run it in the sandbox to see what it does.")
        elif not self.data.dynamic_conclusive:
            out.append("Run the sandbox again for longer.")
        if self.band_key == "suspicious":
            out.append("Have an analyst review it before anyone installs it.")
        return out or ["No action needed. Scan again if a new version is released."]

    def score_note(self) -> str:
        if self.score - self.base < 1:
            return ""
        # That rule raises a score to 75 at most. Anything higher came from other rules.
        if self.lookalike and 60 < self.score <= 75:
            return (f"The parts add up to {self.base:.1f}. The score was raised to {self.score:.0f} because a "
                    "fixed rule treats any copy of a bank's app as high risk.")
        return f"The parts add up to {self.base:.1f}. Fixed rules raised the final score to {self.score:.1f}."

    @staticmethod
    def ai_text(field: Any, minimum: int = 25) -> str:
        """A field the AI wrote, or nothing when a fallback filled it in."""
        text = " ".join(str(getattr(field, "value", field) or "").split())
        return "" if len(text) < minimum or _NOT_AI.search(text) else text


# ---------------------------------------------------------------------------
# Drawn pieces
# ---------------------------------------------------------------------------

class _RiskScale(Flowable):
    """Where the score sits between 0 and 100, with every band named."""

    def __init__(self, score: float, key: str, width: float):
        super().__init__()
        self.score, self.key, self.width, self.height = score, key, width, 34

    def draw(self) -> None:
        c = self.canv
        at = max(0.0, min(100.0, self.score)) / 100.0 * self.width
        for key, name, low, high, limits in BANDS:
            x, w = low / 100.0 * self.width, (high - low) / 100.0 * self.width
            on = key == self.key
            c.setFillColor(colors.HexColor(BAND_COLOURS[key][0 if on else 1]))
            c.rect(x, 16, w - (0 if high == 100 else 1.5), 8, stroke=0, fill=1)
            c.setFillColor(INK if on else MUTED)
            c.setFont(_Fonts.bold if on else _Fonts.regular, 7.5)
            if high == 100:
                c.drawRightString(self.width, 5, f"{name} {limits}")
            else:
                c.drawString(x, 5, f"{name} {limits}")
        c.setFillColor(INK)
        p = c.beginPath()
        p.moveTo(at - 4, 32)
        p.lineTo(at + 4, 32)
        p.lineTo(at, 25.5)
        p.close()
        c.drawPath(p, stroke=0, fill=1)


class _Bar(Flowable):
    """One horizontal bar from 0 to 100, for a table cell."""

    def __init__(self, percent: float, width: float):
        super().__init__()
        self.percent, self.width, self.height = max(0.0, min(100.0, percent)), width, 9

    def draw(self) -> None:
        self.canv.setFillColor(TRACK)
        self.canv.rect(0, 0, self.width, 7, stroke=0, fill=1)
        self.canv.setFillColor(BLUE)
        self.canv.rect(0, 0, self.width * self.percent / 100.0, 7, stroke=0, fill=1)


class _Swatch(Flowable):
    def __init__(self, colour: str):
        super().__init__()
        self.colour, self.width, self.height = colour, 22, 9

    def draw(self) -> None:
        self.canv.setFillColor(colors.HexColor(self.colour))
        self.canv.setStrokeColor(RULE)
        self.canv.rect(0, -1, self.width, self.height, stroke=1, fill=1)


class _Document(BaseDocTemplate):
    """Adds PDF bookmarks, and remembers how many pages were laid out."""

    pages = 0

    def afterFlowable(self, flowable: Flowable) -> None:
        title = getattr(flowable, "_bookmark", None)
        if title:
            key = "section-%d" % id(flowable)
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(title, key, level=0, closed=False)

    def afterPage(self) -> None:
        self.pages = max(self.pages, self.page)


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------

# Plain words for the behaviour types the sandbox counts. A type missing here
# is printed in its own words rather than dropped.
_BEHAVIOUR = {
    "FILE_ACCESS": "Opened a sensitive file",
    "NATIVE_LIBRARY_LOAD": "Loaded a compiled library",
    "APP_LIFECYCLE": "Opened, resumed or closed a screen",
    "DEBUGGER_CHECK": "Checked whether a debugger was attached",
    "WEBVIEW_JS_BRIDGE": "Let a web page inside the app call app code",
    "WEBVIEW_NAVIGATION": "Opened a page in the built-in web view",
    "WEBVIEW_SCRIPT_EXECUTION": "Ran script inside the built-in web view",
    "SOCKET_CONNECTION": "Connected to a server",
    "KEYSTORE_ACCESS": "Used the phone's key store",
}

_GOAL_STATUS = {
    "COMPLETED": "Done",
    "PARTIAL_SUCCESS": "Partly done",
    "FAILED": "Tried, no result",
    "NOT_REACHED": "Not reached",
    "UNSUPPORTED": "Cannot be measured",
    "SKIPPED": "Skipped",
    "TIMED_OUT": "Ran out of time",
}

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MED": 2, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SEVERITY_NAME = {"MED": "Medium"}
# Records the sandbox writes about its own work. They are not findings.
_OWN_RECORDS = {"screenshot", "harness_action", "harness", "diagnostic", "smoke"}


class ReportPDF:
    def __init__(self, data: Any, apk_dir: Optional[Path] = None):
        _load_fonts()
        self.data = data
        self.facts = CaseFacts(data)
        self.apk_dir = Path(apk_dir) if apk_dir else None
        self._images: Dict[str, Tuple[bytes, float]] = {}
        self._section = 0
        self._total = 0
        self._styles()

    # -- styles --------------------------------------------------------------
    def _styles(self) -> None:
        def style(name: str, size: float, lead: float, colour=BODY, font=None, **kw) -> ParagraphStyle:
            return ParagraphStyle(name, fontName=font or _Fonts.regular, fontSize=size, leading=lead,
                                  textColor=colour, **kw)

        self.body = style("body", 9.5, 14, spaceAfter=6)
        self.lead = style("lead", 13, 18.5, INK)
        self.small = style("small", 8, 11.5, MUTED)
        self.h1 = style("h1", 15, 19, INK, _Fonts.bold, spaceBefore=17, spaceAfter=6)
        self.h2 = style("h2", 10.5, 14, INK, _Fonts.bold, spaceBefore=10, spaceAfter=3)
        self.app = style("app", 25, 30, INK, _Fonts.bold)
        self.cell = style("cell", 8.8, 12.2)
        self.cell_ink = style("cell_ink", 8.8, 12.2, INK, _Fonts.bold)
        self.cell_right = style("cell_right", 8.8, 12.2, INK, alignment=2)
        self.cell_total = style("cell_total", 10.5, 14, INK, _Fonts.bold, alignment=2)
        self.head = style("head", 7.8, 10.5, MUTED, _Fonts.bold)
        self.head_right = style("head_right", 7.8, 10.5, MUTED, _Fonts.bold, alignment=2)
        # Hashes, paths and package names have no spaces, so they break anywhere.
        self.mono = style("mono", 8, 11.5, BODY, _Fonts.mono, splitLongWords=1, wordWrap="CJK")
        self.item = style("item", 9.5, 13.5, BODY, leftIndent=13, bulletIndent=0, spaceAfter=4)
        self.step = style("step", 9.5, 13.5, BODY, leftIndent=17, bulletIndent=0, spaceAfter=4,
                          bulletFontName=_Fonts.regular, bulletFontSize=9.5)

    # -- small builders --------------------------------------------------------
    def _p(self, text: Any, style: Optional[ParagraphStyle] = None) -> Paragraph:
        return Paragraph(_esc(text), style or self.body)

    def _title(self, text: str) -> List[Flowable]:
        self._section += 1
        heading = Paragraph(f"{self._section}. {_esc(text)}", self.h1)
        heading._bookmark = _plain(text)
        return [CondPageBreak(110), heading]

    def _bullets(self, items: Sequence[str], numbered: bool = False) -> List[Flowable]:
        return [Paragraph(_esc(t), self.step if numbered else self.item, bulletText=f"{i}." if numbered else "\u2022")
                for i, t in enumerate(items, 1)]

    def _table(self, rows: List[List[Any]], widths: Sequence[float], header: bool = True,
               extra: Sequence[Tuple] = (), pad: float = 4.3) -> Table:
        """Every table in the report: full width, hairlines, one left edge."""
        scale = WIDTH / float(sum(widths))
        table = Table(rows, colWidths=[w * scale for w in widths], repeatRows=1 if header else 0)
        style = [
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (0, -1), 0),
            ("LEFTPADDING", (1, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), pad),
            ("BOTTOMPADDING", (0, 0), (-1, -1), pad + 0.5),
            ("LINEBELOW", (0, 0), (-1, -1), 0.5, RULE),
        ]
        if header:
            style.append(("LINEBELOW", (0, 0), (-1, 0), 0.9, INK))
        table.setStyle(TableStyle(style + list(extra)))
        return table

    def _grid(self, names: Sequence[str], rows: Sequence[Sequence[Any]], widths: Sequence[float],
              right: Sequence[int] = ()) -> Table:
        head = [self._p(n, self.head_right if i in right else self.head) for i, n in enumerate(names)]
        body = [[c if isinstance(c, Flowable) else self._p(c, self.cell_right if i in right else self.cell)
                 for i, c in enumerate(row)] for row in rows]
        return self._table([head] + body, widths)

    def _facts(self, rows: Sequence[Tuple[str, Any]], first: float = 150) -> Table:
        return self._table(
            [[self._p(k, self.cell_ink), v if isinstance(v, Flowable) else self._p(v, self.cell)]
             for k, v in rows], (first, WIDTH - first), header=False, pad=3)

    # -- images ---------------------------------------------------------------
    def _shot_path(self, shot: Dict[str, Any]) -> Optional[Path]:
        if not self.apk_dir:
            return None
        root = self.apk_dir.resolve()
        for key in ("filename", "report_path", "path"):
            name = str(shot.get(key) or "").strip()
            if not name:
                continue
            for candidate in (root / name, root / "screenshots" / Path(name).name):
                try:
                    resolved = candidate.resolve()
                    if resolved.is_file() and resolved.is_relative_to(root):
                        return resolved
                except OSError:
                    continue
        return None

    def _shot(self, path: Path, width: float) -> Optional[Image]:
        """A screenshot at its own proportions, reduced to print size once."""
        key = str(path)
        if key not in self._images:
            try:
                from PIL import Image as PILImage

                with PILImage.open(path) as source:
                    picture = source.convert("RGB")
                    ratio = picture.height / float(picture.width)
                    picture.thumbnail((520, 1300))
                    buffer = io.BytesIO()
                    picture.save(buffer, "JPEG", quality=84, optimize=True)
                self._images[key] = (buffer.getvalue(), ratio)
            except Exception as exc:  # noqa: BLE001
                logger.warning("[PDF] Screenshot could not be read (%s): %s", path.name, exc)
                return None
        raw, ratio = self._images[key]
        return Image(io.BytesIO(raw), width=width, height=width * ratio)

    def _shots(self) -> List[Tuple[Dict[str, Any], Path]]:
        """Stored screenshots in the order they were taken."""
        found = [(s, self._shot_path(s)) for s in self.data.screenshots if isinstance(s, dict)]
        kept = [(s, p) for s, p in found if p is not None]
        return sorted(kept, key=lambda x: _num(x[0].get("timestamp_ms")))

    def _distinct_shots(self, limit: int) -> List[Tuple[Dict[str, Any], Path]]:
        """Different screens of the app itself, for the first page."""
        package = str(self.data.package_name.value)
        out, seen = [], set()
        for shot, path in self._shots():
            if str(shot.get("foreground_package") or package) != package:
                continue
            if "not captured" in str(shot.get("visual_observation") or ""):
                continue
            key = shot.get("layout_hash") or shot.get("screen_hash") or path.name
            if key in seen:
                continue
            seen.add(key)
            out.append((shot, path))
        return out[:limit]

    def _strip(self, shots: Sequence[Tuple[Dict[str, Any], Path]], per_row: int, captions: bool) -> List[Flowable]:
        gap = 12.0
        width = (WIDTH - gap * (per_row - 1)) / per_row
        out: List[Flowable] = []
        for start in range(0, len(shots), per_row):
            cells: List[Any] = []
            for shot, path in shots[start:start + per_row]:
                image = self._shot(path, width - 1)
                if image is None:
                    cells.append("")
                    continue
                image.hAlign = "LEFT"
                cell: List[Flowable] = [image]
                if captions:
                    cell += [Spacer(1, 3), self._p(self._caption(shot), self.small)]
                cells.append(cell)
            cells += [""] * (per_row - len(cells))
            table = Table([cells], colWidths=[width + gap] * (per_row - 1) + [width])
            table.setStyle(TableStyle([
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-2, -1), gap), ("RIGHTPADDING", (-1, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]))
            out.append(table)
        return out

    @staticmethod
    def _caption(shot: Dict[str, Any]) -> str:
        text = str(shot.get("screen_summary") or shot.get("description") or shot.get("title") or "Screen")
        name = str(shot.get("screenshot_id") or "")
        return f"{name}: {text}" if name else text

    # -- page furniture ---------------------------------------------------------
    def _integrity(self) -> str:
        """SHA-256 over the fields that identify this report, in a fixed order."""
        d = self.data
        fields = {
            "sha256": str(d.sha256.value), "sha1": str(d.sha1.value), "md5": str(d.md5.value),
            "package_name": str(d.package_name.value), "engine": str(d.engine_version.value),
            "generated_at": str(d.report_generated_at.value),
            "final_risk_score": str(d.final_risk_score.value), "risk_band": str(d.risk_band.value),
        }
        return hashlib.sha256(
            json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    def _draw_page(self, canvas, doc) -> None:
        canvas.saveState()
        right = PAGE_W - MARGIN
        if doc.page == 1:
            canvas.setFillColor(NAVY)
            canvas.rect(0, PAGE_H - BANNER_H, PAGE_W, BANNER_H, stroke=0, fill=1)
            canvas.setFillColor(SAFFRON)
            canvas.rect(0, PAGE_H - BANNER_H - 2.5, PAGE_W, 2.5, stroke=0, fill=1)
            middle = PAGE_H - BANNER_H / 2.0
            canvas.setFillColor(colors.white)
            canvas.setFont(_Fonts.bold, 17)
            canvas.drawString(MARGIN, middle + 1, BRAND.WORDMARK)
            canvas.setFont(_Fonts.bold, 10.5)
            canvas.drawRightString(right, middle + 2, "Threat investigation report")
            canvas.setFont(_Fonts.regular, 8.5)
            canvas.setFillColor(colors.HexColor("#b9cde8"))
            canvas.drawString(MARGIN, middle - 13, BRAND.DESCRIPTOR)
            canvas.drawRightString(right, middle - 13, _plain(self.data.report_generated_at.value))
        else:
            y = PAGE_H - 36
            x = MARGIN
            mark = BRAND.mark_path(small=True)
            if mark is not None:
                try:
                    canvas.drawImage(ImageReader(str(mark)), x, y - 3, width=13, height=13, mask="auto")
                    x += 18
                except Exception:  # noqa: BLE001 - a logo must never stop an export
                    pass
            canvas.setFillColor(INK)
            canvas.setFont(_Fonts.bold, 8.5)
            canvas.drawString(x, y, BRAND.WORDMARK)
            x += canvas.stringWidth(BRAND.WORDMARK, _Fonts.bold, 8.5) + 10
            canvas.setFillColor(MUTED)
            canvas.setFont(_Fonts.regular, 8.5)
            canvas.drawString(x, y, _plain(_clip(self.data.app_name.value, 44)))
            canvas.setFillColor(colors.HexColor(BAND_COLOURS[self.facts.band_key][2]))
            canvas.setFont(_Fonts.bold, 8.5)
            canvas.drawRightString(right, y, f"{self.facts.score:.1f}  {_plain(self.data.risk_band.value)}")
            canvas.setStrokeColor(RULE)
            canvas.setLineWidth(0.6)
            canvas.line(MARGIN, y - 9, right, y - 9)

        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.6)
        canvas.line(MARGIN, 40, right, 40)
        canvas.setFillColor(MUTED)
        canvas.setFont(_Fonts.regular, 7)
        canvas.drawString(MARGIN, 29, f"{_plain(_clip(self.data.case_id.value, 40))}  |  {DOCUMENT_CLASSIFICATION}")
        canvas.drawCentredString(PAGE_W / 2.0 + 60, 29, "Uncontrolled when printed")
        canvas.drawRightString(right, 29, f"Page {doc.page} of {self._total}")
        canvas.restoreState()

    # -- page 1 -------------------------------------------------------------------
    def _page_one(self) -> List[Flowable]:
        f, d = self.facts, self.data
        ink = BAND_COLOURS[f.band_key][2]
        out: List[Flowable] = [
            self._p(_clip(d.app_name.value, 60), self.app),
            self._p(d.package_name.value, self.mono),
            Spacer(1, 10),
            self._p(f.headline(), self.lead),
            Spacer(1, 12),
        ]

        score = Paragraph(
            f'<font name="{_Fonts.bold}" size="32" color="{ink}">{f.score:.1f}</font>'
            f'<font size="9.5" color="#5b6b80"> of 100</font>',
            ParagraphStyle("score", fontName=_Fonts.regular, fontSize=32, leading=36))
        band = Paragraph(_esc(THEME.band_label(d.risk_band.value)),
                         ParagraphStyle("band", fontName=_Fonts.bold, fontSize=10, leading=13,
                                        textColor=colors.HexColor(ink)))
        row = Table([[[score, band], _RiskScale(f.score, f.band_key, WIDTH - 150)]], colWidths=[150, WIDTH - 150])
        row.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 11),
            ("LINEABOVE", (0, 0), (-1, 0), 0.6, RULE), ("LINEBELOW", (0, -1), (-1, -1), 0.6, RULE),
        ]))
        out.append(row)

        why: List[Flowable] = [self._p("Why this verdict", self.h2)]
        reasons = f.reasons()
        for title, detail in reasons[:6]:
            text = f'<font name="{_Fonts.bold}" color="#0f172a">{_esc(title)}</font>'
            if detail:
                text += "<br/>" + _esc(_clip(detail, 170))
            why.append(Paragraph(text, self.item, bulletText="\u2022"))
        if len(reasons) > 6:
            why.append(self._p(f"{len(reasons) - 6} more reasons are in the sections that follow.", self.small))
        if not reasons:
            why.append(self._p("No single warning sign stands out. The section on how the score was built "
                               "shows where it comes from."))
        absent = f.not_found()
        if absent:
            why.append(self._p(f"Checked and not found: {_join(absent)}.", self.small))
        todo: List[Flowable] = [self._p("What to do now", self.h2)] + self._bullets(f.next_steps(), numbered=True)
        half = (WIDTH - 26) / 2.0
        columns = Table([[why, todo]], colWidths=[half + 26, half])
        columns.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (0, 0), 26), ("RIGHTPADDING", (1, 0), (1, 0), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 12), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        out.append(columns)

        shots = self._distinct_shots(5)
        if shots:
            out.append(KeepTogether(
                [self._p("What the app looks like", self.h2), Spacer(1, 3)] + self._strip(shots, 5, captions=False)))
        out += [Spacer(1, 4), self._p(
            f"File checked: SHA-256 {d.sha256.value}. The results relate only to this file. They were produced "
            "automatically and no person has reviewed them.", self.small)]
        return out

    # -- sections -------------------------------------------------------------------
    def _summary(self) -> List[Flowable]:
        f, d = self.facts, self.data
        text = f.ai_text(d.plain_english_narrative)
        if not text:
            return []
        out = self._title("Summary written by the AI") + [
            self._p("The AI wrote this section from the evidence. It did not set the score.", self.small),
            Spacer(1, 3), self._p(text)]
        for label, field in (("Likely aim", d.fraud_objective), ("Effect on customers", d.customer_impact),
                             ("Effect on the bank", d.banking_impact),
                             ("Draft message to customers", d.customer_advisory_draft)):
            value = f.ai_text(field)
            if value:
                out += [self._p(label, self.h2), self._p(value)]
        extra = [t for t in (f.ai_text(x, 8) for x in _list(d.cert_in_recommendations)) if t]
        if extra:
            out += [self._p("Suggested CERT-In actions", self.h2)] + self._bullets(extra)
        return out

    def _lookalike(self) -> List[Flowable]:
        f, d = self.facts, self.data
        copy = f.lookalike
        if not copy:
            if d.vide_status.value == "NOT_AVAILABLE":
                return []
            return self._title("Bank look-alike check") + [
                self._p("The app's screens were compared with the bank apps this platform knows. None matched.")]
        out = self._title(f"Compared with the real {copy['app']}")
        parts = (("Wording", d.vide_jaccard), ("Screen layout", d.vide_viewtree), ("Colours", d.vide_color))
        if any(value for _, value in parts):
            rows = [(name, _Bar(value * 100, 270), f"{value * 100:.0f}%") for name, value in parts]
            chart: Flowable = self._grid(
                ("Part of the screen", "How much matches", ""), rows, (120, 300, 60), right=(2,))
        else:
            chart = self._p(f"The overall match is {copy['percent']}%." if copy["percent"]
                            else "How closely the screens match was not recorded.")
        # Kept whole: a chart whose caption is on the next sheet reads as a claim.
        out = [KeepTogether([out[1], chart, Spacer(1, 4), self._p(
            "The comparison is against reference screens kept by this platform, not against the bank's own files. "
            "A match shows visual similarity. It does not prove who made the app.", self.small)])]

        text = _dict(d.vide_forensics.get("ui_text"))
        matched = _list(text.get("matched_strings")) or _list(
            _dict(f.vide.get("vide_compare")).get("matched_strings"))
        if matched:
            total = int(_num(text.get("target_count")))
            title = f"Text found in both apps ({len(matched)}" + (f" of {total})" if total else ")")
            out += [self._p(title, self.h2),
                    self._p(", ".join(f"\u201c{_clip(m, 60)}\u201d" for m in matched[:24]) + ".")]
        rows = []
        for m in _list(_dict(d.vide_forensics.get("color_scheme")).get("matches"))[:8]:
            m = _dict(m)
            real, found = str(m.get("baseline_hex") or ""), str(m.get("suspect_hex") or "")
            if re.fullmatch(r"#[0-9A-Fa-f]{6}", real) and re.fullmatch(r"#[0-9A-Fa-f]{6}", found):
                rows.append((_Swatch(real), real, _Swatch(found), found, f"{_num(m.get('delta_e')):.1f}",
                             str(m.get("verdict") or "").capitalize()))
        if rows:
            out.append(KeepTogether([
                self._p("Matching colours", self.h2),
                self._grid(("Bank", "", "This app", "", "Difference", ""), rows, (32, 80, 46, 80, 70, 140), right=(4,)),
                Spacer(1, 4),
                self._p("Difference is the CIE Delta E 2000 distance. A smaller number means a closer colour.", self.small)]))
        return out

    def _score(self) -> List[Flowable]:
        f, d = self.facts, self.data
        b = f.breakdown
        out = self._title("How the score was built")
        if not b:
            return out + [self._p("The engine did not save its working for this case.")]
        weights = _dict(b.get("axes_used"))
        excluded = set(_list(b.get("axes_excluded")))
        table = [[self._p(h, self.head_right if i else self.head)
                  for i, h in enumerate(("Part", "Score of 100", "Counts for", "Adds"))]]
        for key, label in (("stei", "What is in the file"), ("dynamic", "What it did when run"),
                           ("correlation", "Threat databases"), ("banking_impact", "Impact on banks")):
            value, weight = _num(b.get(key)), _num(weights.get(key))
            if key in excluded or (weights and weight <= 0):
                looked_up = key == "correlation" and _dict(f.raw.get("threat_correlation")).get("available")
                cells = ("Too little known" if looked_up else "Not checked", "", "Not counted")
            elif weights:
                cells = (f"{value:.1f}", f"{weight * 100:.0f}%", f"{value * weight:.1f}")
            else:
                cells = (f"{value:.1f}", THEME.NULL_NOT_RECORDED, "")
            table.append([self._p(label, self.cell)] + [self._p(c, self.cell_right) for c in cells])
        table.append([self._p("Parts added together", self.cell), "", "", self._p(f"{f.base:.1f}", self.cell_right)])
        if f.score - f.base >= 1:
            table.append([self._p("Raised by a fixed rule", self.cell), "", "",
                          self._p(f"+{f.score - f.base:.1f}", self.cell_right)])
        table.append([self._p("Final score", self.cell_ink), "", "", self._p(f"{f.score:.1f}", self.cell_total)])
        out.append(self._table(table, (230, 90, 90, 90)))
        note = f.score_note()
        out += [Spacer(1, 6), self._p(
            (note + " " if note else "") + "Every number comes from the scoring engine. The AI cannot change them.")]

        used = _dict(b.get("stei_weights_used"))
        hidden = {str(a).lower() for a in _list(b.get("stei_axes_excluded"))}
        if _dict(b.get("stei_axes")):
            rows = []
            for key, label, field in (
                    ("ct", "Can steal login details", d.stei_ct), ("bt", "Aimed at bank customers", d.stei_bt),
                    ("pr", "Risky permissions", d.stei_pr), ("ob", "Hard-to-read code", d.stei_ob),
                    ("ir", "Suspicious servers", d.stei_ir)):
                weight = _num(used.get(key))
                if key in hidden:
                    rows.append((label, "Hidden", "", ""))
                elif used:
                    rows.append((label, f"{field.value:.1f}", f"{weight * 100:.0f}%", f"{field.value * weight:.1f}"))
                else:
                    rows.append((label, f"{field.value:.1f}", THEME.NULL_NOT_RECORDED, ""))
            out.append(KeepTogether([
                self._p("Inside \u201cWhat is in the file\u201d", self.h2),
                self._grid(("Check", "Score of 100", "Counts for", "Adds"), rows, (230, 90, 90, 90), right=(1, 2, 3))]))

        recorded = _dict(_dict(f.raw.get("risk_explanation")).get("component_evidence"))
        lines = [re.sub(r"^\[[A-Z]\]\s*", "", str(x))
                 for key in ("stei", "dynamic", "correlation", "banking") for x in _list(recorded.get(key))]
        if lines:
            out += [self._p("What the engine recorded", self.h2)] + self._bullets([_clip(x[:1].upper() + x[1:], 260) for x in lines[:14]])
        return out

    def _behaviour(self) -> List[Flowable]:
        f, d = self.facts, self.data
        dyn = f.dynamic
        out = self._title("What the app did when run")
        if not d.dynamic_ran:
            why = _clip(dyn.get("error"), 200)
            return out + [self._p(
                "The app was not run, so this report says nothing about how it behaves. A missing run is not evidence "
                "of benign behaviour." + (f" Reason recorded: {why}" if why else ""))]

        c = _dict(dyn.get("dynamic_coverage")) or _dict(f.breakdown.get("dynamic_coverage"))
        total, done = int(_num(c.get("goals_total"))), int(_num(c.get("goals_successful")))
        intro = ("The app was run on an isolated Android device and what it did was recorded."
                 if d.dynamic_conclusive else "The app was run, but not enough was seen to judge how it behaves.")
        if total and done < total:
            intro += (f" The run fully covered {done} of {total} planned checks, so other behaviour may have been "
                      "missed. That gap is not evidence of benign behaviour.")
        elif not d.dynamic_conclusive:
            intro += " An empty run is not evidence of benign behaviour."
        out.append(self._p(intro))

        stages = f.stages()
        if stages:
            out += [self._p("Fraud steps seen, in order", self.h2),
                    self._grid(("Step", "What was seen"), [(a, _clip(b, 260)) for a, b in stages], (160, 340))]

        seen = {str(k): int(_num(v)) for k, v in _dict(dyn.get("behaviors_observed")).items() if _num(v) > 0}
        if seen:
            rows = [(_BEHAVIOUR.get(k, k.replace("_", " ").capitalize()), str(v))
                    for k, v in sorted(seen.items(), key=lambda x: -x[1])]
            out += [self._p("Actions recorded", self.h2),
                    self._grid(("Action", "Times"), rows, (420, 80), right=(1,)), Spacer(1, 4),
                    self._p("Ordinary apps do many of these too. They describe the run and are not warnings "
                            "on their own.", self.small)]

        flows = [x for x in _list(dyn.get("network_flows")) if isinstance(x, dict)]
        if flows:
            rows = [(self._p(_clip(x.get("url") or x.get("ip"), 160), self.mono),
                     str(x.get("method") or "").replace("_", " "),
                     str(int(_num(x.get("observation_count"), 1)))) for x in flows[:20]]
            read = d.network_collection.get("encrypted_traffic_inspected")
            note = ("Encrypted traffic was opened and read." if read
                    else "Encrypted traffic was not opened, so what was sent is not known.")
            if len(flows) > 20:
                note += f" {len(flows) - 20} more addresses are in the case file."
            out += [self._p("Servers contacted", self.h2),
                    self._grid(("Address", "How", "Times"), rows, (330, 110, 60), right=(2,)),
                    Spacer(1, 4), self._p(note, self.small)]

        techniques = [t for t in d.mitre_techniques if isinstance(t, dict) and t.get("id")]
        if techniques:
            rows = [(str(t["id"]), str(t.get("name") or ""),
                     "Seen while running" if t.get("basis") == "OBSERVED" else "Inferred from the file",
                     ", ".join(map(str, _list(t.get("evidence_ids"))))) for t in techniques[:20]]
            out += [self._p("MITRE ATT&CK techniques", self.h2),
                    self._grid(("Technique", "Name", "Basis", "Evidence"), rows, (70, 190, 110, 130))]

        goals = [g for g in _list(c.get("goal_states")) if isinstance(g, dict) and g.get("goal_name")]
        if goals:
            rows = [(str(g["goal_name"]), _GOAL_STATUS.get(str(g.get("status")), str(g.get("status") or "")))
                    for g in goals]
            middle = (len(rows) + 1) // 2
            left, other = rows[:middle], rows[middle:]
            other += [("", "")] * (len(left) - len(other))
            out.append(KeepTogether([
                self._p("Planned checks", self.h2),
                self._grid(("Check", "Result", "Check", "Result"),
                           [a + b for a, b in zip(left, other)], (150, 95, 160, 95))]))
        return out

    def _file(self) -> List[Flowable]:
        f, d = self.facts, self.data

        def names(items: Sequence[Dict[str, Any]]) -> str:
            return ", ".join(str(p.get("name") or p.get("permission") or "").replace("android.permission.", "")
                             for p in items)

        out = self._title("What is in the file")
        perms = [p for p in d.permissions if isinstance(p, dict)]
        risky = [p for p in perms if p.get("dangerous")]
        if risky:
            out += [self._p(f"Sensitive permissions ({len(risky)} of {len(perms)})", self.h2),
                    self._p(_clip(names(risky), 1200) + ".")]
            rest = [p for p in perms if not p.get("dangerous")]
            if rest:
                out.append(self._p("Also asks for: " + _clip(names(rest), 900) + ".", self.small))
        elif perms:
            out += [self._p("Permissions", self.h2),
                    self._p(f"The app asks for {len(perms)}, and none is sensitive: {_clip(names(perms), 900)}.")]
        else:
            out.append(self._p("No permissions were recorded for this file."))

        apis = [str(a) for a in _list(_dict(f.raw.get("technical_view")).get("apis_fired"))] + [
            str(a.get("api")) for a in d.suspicious_apis if isinstance(a, dict) and a.get("api")]
        rows: List[Tuple[Any, ...]] = [("Code", f"Uses {a}", "") for a in OrderedDict.fromkeys(apis)]
        for kind, items in (("Manifest", d.manifest_findings), ("Code", d.code_findings)):
            for item in _list(items):
                if isinstance(item, dict) and (item.get("title") or item.get("description")):
                    rows.append((kind, _clip(item.get("title") or item.get("description"), 160),
                                 str(item.get("severity") or "").capitalize()))
        if rows:
            rated = any(row[2] for row in rows)
            out += [self._p("Findings in the file", self.h2),
                    self._grid(("Where", "Finding", "Severity"), rows[:40], (80, 340, 80)) if rated
                    else self._grid(("Where", "Finding"), [row[:2] for row in rows[:40]], (80, 420))]
            if len(rows) > 40:
                out.append(self._p(f"{len(rows) - 40} more are in the case file.", self.small))

        scenarios = [s for s in _list(d.threat_scenarios) if isinstance(s, dict) and s.get("indicator")]
        if scenarios:
            out += [self._p("What those findings could be used for", self.h2),
                    self._grid(("Finding", "Possible use", "Found in the code"),
                               [(str(s["indicator"]), _clip(s.get("threat_scenario"), 120), _clip(s.get("evidence"), 160))
                                for s in scenarios[:12]], (130, 170, 200)),
                    Spacer(1, 4), self._p("These describe what the code makes possible. They are not things the app "
                                          "was seen doing.", self.small)]

        banks = [str(b.get("package") or "") for b in _list(d.banking_targets) if isinstance(b, dict) and b.get("package")]
        if banks:
            out += [self._p("Bank apps named in the file", self.h2), self._p(", ".join(banks[:30]) + ".")]

        out.append(self._p("Addresses written in the file", self.h2))
        # The scanner keeps the whole string an address was found in, which is
        # often a sentence from a library's error message. Only the address counts.
        found: "OrderedDict[str, str]" = OrderedDict()
        for i in _list(d.iocs):
            if isinstance(i, dict) and i.get("indicator"):
                text = str(i["indicator"])
                for address in _ADDRESS.findall(text) or [text]:
                    found.setdefault(address.rstrip(".,;:)'"), str(i.get("reputation") or "Not checked"))
        if found:
            checked = any(state != "Not checked" for state in found.values())
            shown = list(found.items())[:20]
            note = "An address in the file is not proof that the app contacts it."
            if not checked:
                note += " None were checked against a threat database."
            if len(found) > len(shown):
                note += f" {len(found) - len(shown)} more are in the case file."
            out += [self._grid(("Address", "Reputation"), [(self._p(_clip(a, 160), self.mono), state)
                                                            for a, state in shown], (400, 100)) if checked
                    else self._grid(("Address",), [(self._p(_clip(a, 160), self.mono),) for a, _ in shown], (500,)),
                    Spacer(1, 4), self._p(note, self.small)]
        else:
            out.append(self._p("None were found."))
        return out

    def _databases(self) -> List[Flowable]:
        d = self.data
        out = self._title("Threat databases")
        if d.threat_intel_status.value == "NO_ANSWER":
            return out + [self._p("The outside databases were asked about this file and did not answer, so this part "
                                  "was left out of the score. Try the lookup again. That says nothing about the file "
                                  "either way.")]
        if d.threat_intel_status.value != "AVAILABLE":
            return out + [self._p("No outside database was checked for this case, so this part was left out of the "
                                  "score. That says nothing about the file either way.")]
        tc = _dict(self.facts.raw.get("threat_correlation"))
        silent = [str(name) for name in _list(tc.get("sources_unavailable"))]

        def said(name: str, known: Any, answer: str) -> str:
            if name not in silent:
                return answer
            return f"{answer} (earlier answer)" if known else "Did not answer"

        ratio, engines = str(d.vt_detection_ratio.value), d.vt_total_engines.value
        rows = [(name, said(name, known, answer)) for name, known, answer in (
            ("VirusTotal", engines or tc.get("vt_hash_in_database") is False,
             ratio + (" engines flag this file" if engines else "")),
            ("AlienVault OTX", d.otx_pulse_count.value, f"{d.otx_pulse_count.value} reports mention it"),
            ("AbuseIPDB", d.abuseipdb_score.value,
             f"The worst address scores {d.abuseipdb_score.value:.0f} of 100"),
        )]
        if d.correlated_family.value not in ("", "None"):
            rows.append(("Family they name", str(d.correlated_family.value)))
        return out + [self._facts(rows)]

    @staticmethod
    def _finding_text(record: Dict[str, Any]) -> str:
        text = str(record.get("description") or record.get("title") or "").strip()
        if not text or text.startswith(("{", "[")):
            path = _dict(record.get("extra")).get("path") or record.get("path")
            api = str(record.get("api") or "").strip()
            if path:
                text = f"Opened {path}"
            elif api and not api.startswith("{"):
                text = f"Called {api}"
            else:
                text = str(record.get("human_description") or "No description recorded")
        return _clip(text, 230)

    def _evidence(self) -> List[Flowable]:
        records = [r for r in _list(self.data.evidence_records) if isinstance(r, dict)]
        out = self._title("Evidence")
        found = [r for r in records if str(r.get("category") or "").lower() not in _OWN_RECORDS]
        if not found:
            return out + [self._p("No evidence records were stored for this case.")]
        groups: "OrderedDict[Tuple[str, str], List[Dict[str, Any]]]" = OrderedDict()
        for r in found:
            severity = str(r.get("severity") or "INFO").upper()
            groups.setdefault((severity, self._finding_text(r)), []).append(r)
        ordered = sorted(groups.items(), key=lambda g: _SEVERITY_ORDER.get(g[0][0], 5))
        notable = [g for g in ordered if _SEVERITY_ORDER.get(g[0][0], 5) < 3]
        shown = (notable or ordered)[:45]
        rows = []
        for (severity, text), items in shown:
            ids = [str(i.get("finding_id") or i.get("id") or "") for i in items]
            rows.append((ids[0] + (f" and {len(ids) - 1} more" if len(ids) > 1 else ""), text,
                         _SEVERITY_NAME.get(severity, severity.capitalize())))
        left = len(found) - sum(len(items) for _, items in shown)
        intro = f"{len(found)} record{'' if len(found) == 1 else 's'} of the app's behaviour were stored."
        if len(found) == 1:
            intro = "One record of the app's behaviour was stored."
        if left and notable and len(notable) <= 45:
            intro += f" The {left} not listed here are low severity or for information only."
        elif left:
            intro += f" {left} more are in the case file."
        if any(len(items) > 1 for _, items in shown):
            intro += " Repeated records share one row."
        out.append(self._p(intro))
        out.append(self._grid(("Record", "What was recorded", "Severity"), rows, (105, 325, 70)))
        return out

    def _screens(self) -> List[Flowable]:
        shots = self._shots()
        if not shots:
            return []
        strips = self._strip(shots, 5, captions=True)
        head = self._title("Screens captured")
        return [head[0], KeepTogether(
            [head[1], self._p("Taken by the sandbox while the app ran, in order."), Spacer(1, 4), strips[0]])] + strips[1:]

    def _control(self) -> List[Flowable]:
        from sudarshan_core.engines.pdf_generator import telemetry_metadata_rows

        d = self.data
        out = self._title("Document control")
        out.append(self._facts([
            ("Report", d.case_id.value), ("Issued", d.report_generated_at.value), ("Analysed", d.created_at.value),
            ("Handling", DOCUMENT_CLASSIFICATION), ("Made by", d.engine_version.value),
            ("SHA-256", self._p(d.sha256.value, self.mono)),
            *((name, self._p(field.value, self.mono)) for name, field in (("SHA-1", d.sha1), ("MD5", d.md5))
              if field.value not in ("", "Not available")),
            ("Record checksum", self._p(self._integrity(), self.mono)),
        ]))
        out += [
            self._p("Scope, basis and limitations", self.h2),
            self._p("The results relate only to the file identified by the SHA-256 above. They do not cover other "
                    "versions of the same app."),
            self._p("Every finding comes from automated analysis, and the score follows a fixed formula. Where a "
                    "check was not done, this report says so. A check that was not done is not a sign that the app "
                    "is safe: some malware stays quiet until a bank app is opened or a message arrives."),
            self._p("Technical record", self.h2),
        ]
        rows = [("Sandbox status", d.dynamic_status.value), ("Look-alike check status", d.vide_status.value)]
        if d.dynamic_ran:
            rows += [("Sandbox", d.sandbox_provider.value), ("Frida version", d.frida_version.value),
                     ("Time spent running the app", f"{d.analysis_duration.value:.0f} seconds"
                      if d.analysis_duration.value else THEME.NULL_NOT_RECORDED)]
            rows += telemetry_metadata_rows(d.telemetry_diagnostics, d.network_collection)
        out.append(self._facts(rows))
        out.append(KeepTogether([
            self._p("Review and sign-off", self.h2),
            self._p("No person has reviewed this report yet. By signing, a reviewer confirms they have read the "
                    "evidence and accept the findings."),
            Spacer(1, 4),
            self._table([[self._p(role, self.cell_ink), self._p("Name", self.small), self._p("Signature", self.small),
                          self._p("Date", self.small)] for role in ("Reviewed by", "Approved by")],
                        (100, 160, 160, 80), header=False,
                        extra=[("BOTTOMPADDING", (0, 0), (-1, -1), 24)]),
        ]))
        return out

    # -- assembly -----------------------------------------------------------------
    def _story(self) -> List[Flowable]:
        self._section = 0
        story = self._page_one()
        for section in (self._summary, self._lookalike, self._score, self._behaviour, self._file, self._databases,
                        self._evidence, self._screens, self._control):
            for flowable in section():
                # A heading never sits alone at the foot of a page.
                if getattr(flowable, "style", None) is self.h2:
                    story.append(CondPageBreak(70))
                story.append(flowable)
        return story

    def _build(self) -> Tuple[bytes, int]:
        buffer = io.BytesIO()
        name = _plain(self.data.app_name.value)
        doc = _Document(buffer, pagesize=A4, title=f"Threat investigation report: {name}", author="Sudarshan",
                        subject=f"{self.facts.score:.1f} of 100, {_plain(self.data.risk_band.value)}")
        first = Frame(MARGIN, 52, WIDTH, PAGE_H - BANNER_H - 52 - 20, 0, 0, 0, 0, id="first")
        rest = Frame(MARGIN, 52, WIDTH, PAGE_H - 52 - 62, 0, 0, 0, 0, id="rest")
        doc.addPageTemplates([
            PageTemplate(id="first", frames=[first], onPage=self._draw_page, autoNextPageTemplate="rest"),
            PageTemplate(id="rest", frames=[rest], onPage=self._draw_page),
        ])
        doc.build(self._story())
        return buffer.getvalue(), doc.pages

    def generate_pdf(self) -> bytes:
        # Two passes: the first counts the pages so each sheet can say
        # "Page 3 of 9", which is how a reader knows none is missing.
        self._total = 0
        self._total = self._build()[1]
        return self._build()[0]
