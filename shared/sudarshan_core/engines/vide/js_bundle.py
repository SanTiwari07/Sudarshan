r"""Extract UI evidence from bundled JavaScript (Capacitor / React / Cordova).

A modern banking clone is usually a WebView app: the APK ships a Vite/webpack
bundle and ``res/layout`` contains nothing but the bridge activity. All of the
UI - every label the victim reads, every input they type into - is inside
``assets/public/assets/index-*.js``.

Two extraction quirks make a naive scan miss it entirely:

* Minifiers rewrite ``"Login"`` into a **template literal** ``` `Login` ```, so
  a scan for quoted strings finds nothing.
* JSX compiles to ``jsx(\`div\`, ...)`` calls, so element structure survives as
  call arguments rather than as markup.

Nesting is *not* recoverable from a minified bundle - call order does not
reliably encode the tree. This module therefore returns role composition (what
widgets exist, how many) and leaves depth to the HTML/UIAutomator builders,
which do see real structure.
"""

from __future__ import annotations

import os
import re
from itertools import chain
from pathlib import Path
from typing import Iterator, List, Optional, Set, Tuple

from sudarshan_core import native
from sudarshan_core.engines.vide.fuzzy import as_displayed
from sudarshan_core.engines.vide.view_ast import (
    ROLE_CONTAINER,
    ViewNode,
    classify_html,
)
from sudarshan_core.engines.vide.ui_profile import UIProfile

# rust-engine/vide/src/js.rs; the Python below is the fallback.
_rust_ui_strings = native.function("js_ui_strings")
_rust_tags = native.function("js_tags")
_rust_plain = native.function("js_plain")

_QUOTES = ("`", '"', "'")
# jsx(`div`, ...) / jsxs(`h1`, ...) / createElement("div", ...) and the minified
# sequence-expression form a bundler emits: (0,j.jsx)(`div`, ...) - note the
# `)` between the callee and its argument list.
_JSX_TAG_RE = re.compile(
    r"(?:jsxs?|createElement)\s*(?:\)\s*)?\(\s*[`\"']([a-z][a-z0-9]{0,9})[`\"']"
)

# UI text is human-readable prose, not code. These reject the bundle's own
# identifiers, module paths, MIME types and CSS fragments.
_CODEY = re.compile(
    r"(^[a-z]+[A-Z])"                 # camelCase identifier
    r"|[{}()\[\];<>$\\]"              # code punctuation
    r"|^[./#@]"                       # paths, selectors, at-rules
    r"|^\d+(px|rem|em|%|vh|vw|s|ms)$" # CSS dimensions
    r"|^(use|application|text)/"      # directives / MIME
    r"|^-{1,2}[a-z]"                  # CSS custom properties
    r"|^[A-Z_]{2,}$"                  # SCREAMING constants
    r"|^(https?|data|blob):"          # URLs
)
_HAS_LETTERS = re.compile(r"[A-Za-z]{2,}")
_MOSTLY_WORDS = re.compile(r"^[A-Za-z0-9 &?!.,'’()/₹%+-]{2,60}$")

#: Translations are bundled as JSON, whose strings are written the same way.
SCRIPT_SUFFIXES = (".js", ".mjs", ".json")

MAX_BUNDLE_CHARS = 16_000_000
_MAX_STRINGS = 200_000
_MAX_TAGS = 400


# "\x53BI" shows as "SBI", so an escape would hide a label only from us. Every
# escape is matched, so that "\\u200b" is a backslash and then plain text.
_JS_ESCAPE = re.compile(
    r"\\(?:"
    r"(?:u([dD][89abAB][0-9a-fA-F]{2})|u\{0*([dD][89abAB][0-9a-fA-F]{2})\})"
    r"\\(?:u([dD][c-fC-F][0-9a-fA-F]{2})|u\{0*([dD][c-fC-F][0-9a-fA-F]{2})\})"
    r"|x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{0*([0-9a-fA-F]{1,6})\}"
    r"|([0-3][0-7]{0,2}|[4-7][0-7]?)|(\r\n|[\s\S]))"
)


def _unescape(match: "re.Match[str]") -> str:
    high, high_braced, low, low_braced, *codes, octal, char = match.groups()
    if high or high_braced:
        code = (int(high or high_braced, 16) & 0x3FF) << 10
        code += 0x10000 + (int(low or low_braced, 16) & 0x3FF)
    elif octal:
        code = int(octal, 8)
    elif char:
        if char == "\\":
            return match[0]
        if char in "fnrtv":
            return " "
        # "b" is a backspace. After a line break the string just goes on.
        if char in "b\r\n\u2028\u2029":
            return ""
        code = ord(char)
    else:
        code = int(next(filter(None, codes)), 16)
    if code > 0x10FFFF:
        return ""
    char = as_displayed(chr(code))
    # A quote or a backslash would change where the string ends.
    if char == "'":
        return "’"
    if char and (char in '"`\\' or char.isspace() or "\ud800" <= char <= "\udfff"):
        return " "
    return char


def read_asset(path: Path) -> str:
    """Start of a bundled web file, or nothing if it cannot be read."""
    try:
        with path.open("rb") as file:
            # `read` reserves what it is asked for, however short the file is.
            size = min(MAX_BUNDLE_CHARS, os.fstat(file.fileno()).st_size)
            return file.read(size).decode("utf-8", "replace")
    except OSError:
        return ""


def plain_script(script: str) -> str:
    """The script with its escapes replaced by what they show."""
    if _rust_plain:
        return _rust_plain(script)
    return as_displayed(_JS_ESCAPE.sub(_unescape, script) if "\\" in script else script)


#: A comment, a tag, or what a browser skips like a comment: "<?php ?>", "<!x>", "</>".
_MARKUP_START = re.compile(r"<!--|</?([a-zA-Z][^ \t\n\f\r/>]*)|<(?:[!?]|/(?![a-zA-Z]))[^>]*>?")
_COMMENT_END = re.compile(r"--!?>")
#: What HTML calls a space. Python's own list is longer and has characters that can be in a name.
_SPACE = r"[ \t\n\f\r]"
_WORD = r"[^ \t\n\f\r"  # to be closed with "]", after more to leave out
#: The rest of a start tag, attribute by attribute: a quote is a quote only
#: straight after "=", and what it quotes may contain ">".
_TAG_REST = re.compile(
    rf"(?:{_SPACE}|/|{_WORD}/>]{_WORD}/>=]*+"
    rf"(?:{_SPACE}*+={_SPACE}*+(?:\"[^\"]*+\"|'[^']*+'|(?=>)|{_WORD}\"'>]{_WORD}>]*+))?+)*+>"
)
#: Whatever is in these is text up to their end tag, even if it looks like a tag.
_RAW_TEXT = frozenset({"script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes"})
#: Text and tags that need no care, which is nearly all of a page.
_PLAIN_MARKUP = re.compile(
    rf"(?:[^<]++|</?(?!(?:{'|'.join(sorted(_RAW_TEXT))})(?:{_SPACE}|[/>]))[a-zA-Z]"
    rf"(?:[^<>\"'=]++|={_SPACE}*+(?:\"[^\"<>]*+\"|'[^'<>]*+'|[^\s\"'<>=]++))*+>)*+",
    re.IGNORECASE,
)
_RAW_END = {name: re.compile(rf"</{name}(?={_SPACE}|[/>])", re.IGNORECASE) for name in _RAW_TEXT}
#: From here on a <style> or <script> can be part of a drawing, where what is in
#: it is read as tags and shown.
_DRAWING = re.compile(r"<(?:svg|math)(?=[ \t\n\f\r/>])", re.IGNORECASE)
_HAS_TAG = re.compile(r"<[a-zA-Z]")
_MAX_NESTED = 4


def split_scripts(html: str, _depth: int = 0) -> Tuple[str, str]:
    """
    A page's markup, without comments, and the scripts written in it.

    The scripts may be the whole app. The page is read as a browser reads it: a
    comment is not shown, and `<script>` in one, or in an attribute, does not
    start a script. In the markup every "<" and ">" belongs to a tag.
    """
    markup: List[str] = []
    scripts: List[str] = []
    styles: List[str] = []
    end, length = 0, len(html)
    drawing = _DRAWING.search(html)
    drawing_from = 0 if _depth else drawing.start() if drawing else length
    unclosed: Set[str] = set()

    def escaped(text: str) -> str:
        return text.replace("<", "&lt;").replace(">", "&gt;")

    while tag := _MARKUP_START.search(html, _PLAIN_MARKUP.match(html, end).end()):
        markup.append(html[end:tag.start()])
        if tag[0] == "<!--":
            close = _COMMENT_END.search(html, tag.end() - 2)  # "<!-->" is a whole one
            end = close.end() if close else length
            continue
        if not tag[1]:
            end = tag.end()
            continue
        rest = _TAG_REST.match(html, tag.end())
        if not rest:  # A tag that never ends is not shown, nor is what follows.
            end = length
            break
        end = rest.end()
        markup.append(f"<{escaped(html[tag.start() + 1:end - 1])}>")
        name = tag[1].lower()
        if name not in _RAW_TEXT or tag[0][1] == "/":
            continue
        in_drawing = tag.start() >= drawing_from
        close = None if name in unclosed else _RAW_END[name].search(html, end)
        if not close and in_drawing:
            unclosed.add(name)
            continue
        if in_drawing and _depth < _MAX_NESTED and _HAS_TAG.search(html, end, close.start()):
            markup.append(split_scripts(html[end:close.start()], _depth + 1)[0])
        start, end = end, close.start() if close else length
        if name == "script":
            scripts.append(html[start:end])
        elif name == "style":  # Kept, as it can hold a label, but not in mid-word.
            styles.append(f"<br>{escaped(html[start:end])}")
        else:
            markup.append(escaped(html[start:end]))
    markup.append(html[end:])
    return "".join(markup + styles), "\n".join(scripts)


def _is_ui_string(value: str) -> bool:
    text = value.strip()
    if len(text) < 3 or len(text) > 60:
        return False
    if not _HAS_LETTERS.search(text):
        return False
    if not _MOSTLY_WORDS.match(text):
        return False
    if _CODEY.search(text):
        return False
    # Require a capital or a space: "Login", "Available Balance" pass;
    # bare lowercase tokens like "flex" or "column" do not.
    return text[0].isupper() or " " in text


def iter_string_literals(text: str) -> Iterator[str]:
    """
    Yield every JS string/template literal, keeping quote pairing aligned.

    A regex with a bounded body cannot do this: one template literal that is
    longer than the bound - or that contains a backslash escape - fails to
    match, its closing backtick is then read as an *opening* one, and every
    literal after it is mispaired. In a minified bundle that silently drops the
    entire application's UI text, because framework code (which contains the
    long literals) is bundled ahead of app code.

    A quote without a partner is scanned for once. Every later quote of that
    kind before the point where the scan stopped was escaped, so scanning from
    it would stop there too. Repeating the scan let a crafted bundle of escaped
    quotes hold the analysis for hours.
    """
    dead = dict.fromkeys(_QUOTES, 0)
    index = 0
    length = len(text)
    while index < length:
        quote = text[index]
        if quote not in _QUOTES or index < dead[quote]:
            index += 1
            continue
        cursor = index + 1
        while cursor < length:
            char = text[cursor]
            if char == "\\":
                cursor += 3 if text.startswith("\r\n", cursor + 1) else 2
                continue
            if char == quote:
                break
            # A plain quote never spans a line; a template literal may.
            if quote != "`" and char == "\n":
                break
            cursor += 1
        if cursor < length and text[cursor] == quote:
            yield text[index + 1 : cursor]
            index = cursor + 1
        else:
            dead[quote] = cursor
            index += 1


_WORD = re.compile(r"[A-Za-z0-9_$\u0080-\U0010ffff]+")
_LINE_END = re.compile("[\n\r\u2028\u2029]")
_BEFORE_REGEX = frozenset(
    "return typeof case in of do else void delete instanceof new throw yield await extends".split()
)


def _regex_end(text: str, index: int) -> int:
    """Index of the "/" that ends the regular expression, or of the line's end."""
    in_class = False
    while index < len(text) and text[index] not in "\n\r" and (in_class or text[index] != "/"):
        if text[index] == "\\":
            index += 1
        elif text[index] == "[":
            in_class = True
        elif text[index] == "]":
            in_class = False
        index += 1
    return index


def iter_code_literals(text: str) -> Iterator[str]:
    """
    The same literals, found by reading the script as JavaScript: comments and
    regular expressions are passed over, and ``${}`` is read as code.

    Those are where the simple scan loses its place: a comment with three quotes
    in it, in front of the app's code, made it read every label as code and the
    code as labels. This scan in turn can take a division for a regular
    expression, so both are used.
    """
    index, regex_next, in_template, no_regex_before = 0, True, False, 0
    braces: List[bool] = []  # one per open brace: does it close a "${"?
    length = len(text)
    while index < length:
        if in_template:
            cursor = index
            while cursor < length and text[cursor] != "`" and not text.startswith("${", cursor):
                cursor += 2 if text[cursor] == "\\" else 1
            if cursor >= length:
                return
            yield text[index:cursor]
            in_template = False
            regex_next = text[cursor] != "`"
            index = cursor + 1
            if regex_next:
                braces.append(True)
                index += 1
            continue
        char = text[index]
        if text.startswith("/*", index):
            close = text.find("*/", index + 2)
            index = close + 2 if close >= 0 else length
            continue
        if text.startswith("//", index):
            line = _LINE_END.search(text, index)
            index = line.start() if line else length
            continue
        if char == "/" and regex_next and index >= no_regex_before:
            cursor = _regex_end(text, index + 1)
            if text[cursor:cursor + 1] == "/":
                index, regex_next = cursor, False
            else:
                no_regex_before = cursor
        elif char in "\"'":
            cursor = index + 1
            while cursor < length and text[cursor] not in (char, "\n"):
                if text[cursor] == "\\":
                    cursor += 2 if text.startswith("\r\n", cursor + 1) else 1
                cursor += 1
            if text[cursor:cursor + 1] == char:
                yield text[index + 1:cursor]
            index, regex_next = cursor, False
        elif char == "`":
            in_template = True
        elif char == "{":
            braces.append(False)
            regex_next = True
        elif char == "}":
            in_template = bool(braces) and braces.pop()
            regex_next = True
        elif char in ")]":
            regex_next = False
        elif char in " \t\n\r\f\v":
            pass
        elif word := _WORD.match(text, index):
            index, regex_next = word.end(), word[0] in _BEFORE_REGEX
            continue
        else:
            regex_next = True
        index += 1


def extract_ui_strings(bundle: str) -> List[str]:
    """Human-readable UI labels from a minified JS bundle."""
    if _rust_ui_strings:
        return _rust_ui_strings(bundle)
    found: List[str] = []
    seen: Set[str] = set()
    literals = chain(
        iter_string_literals(plain_script(bundle)), map(plain_script, iter_code_literals(bundle))
    )
    for raw in literals:
        text = " ".join(raw.split())
        if not _is_ui_string(text):
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        found.append(text)
        if len(found) >= _MAX_STRINGS:
            break
    return found


def extract_jsx_tags(bundle: str) -> List[str]:
    """HTML tag names from compiled JSX / createElement calls."""
    if _rust_tags:
        return _rust_tags(bundle)
    return [m.group(1).lower() for m in _JSX_TAG_RE.finditer(plain_script(bundle))][:_MAX_TAGS]


def build_bundle_ast(bundle: str) -> Optional[ViewNode]:
    """
    Flat role composition for the bundle.

    Deliberately one level deep: minified call order does not encode nesting,
    and inventing a tree here would feed the structural comparer a shape the
    app does not actually have.
    """
    tags = extract_jsx_tags(bundle)
    if not tags:
        return None
    root = ViewNode(role=ROLE_CONTAINER, tag="bundle")
    for tag in tags:
        root.children.append(ViewNode(role=classify_html(tag), tag=tag))
    return root


def profile_from_js_bundle(bundle: str, source: str = "js_bundle") -> UIProfile:
    """UIProfile from a bundled JS file."""
    if not bundle:
        return UIProfile(source=source)
    text = bundle[:MAX_BUNDLE_CHARS]
    tags = extract_jsx_tags(text)
    return UIProfile(
        source=source,
        strings=extract_ui_strings(text),
        view_sequence=tags,
        colors=[],  # handled by the stylesheet/colour pass
    )
