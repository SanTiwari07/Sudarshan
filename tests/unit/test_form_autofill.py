"""
Filling a real KYC form end to end.

Each test pins one reason a multi-page form (name, parents, IDs, address, card)
was typed into but never submitted when measured on a device.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_ROOT / "shared"))

from sudarshan_core.engines.agentic.credentials import CredentialVault, get_vault  # noqa: E402
from sudarshan_core.engines.agentic.exploration_engine import ExplorationGraph  # noqa: E402
from sudarshan_core.engines.agentic.field_classifier import classify_field  # noqa: E402
from sudarshan_core.engines.agentic.field_constraints import extract_constraints  # noqa: E402
from sudarshan_core.engines.agentic.field_taxonomy import FieldType  # noqa: E402
from sudarshan_core.engines.agentic.agent_memory import AgentMemory  # noqa: E402
from sudarshan_core.engines.agentic.perception import (  # noqa: E402
    UI_DUMP_COMMAND, PerceptionPipeline, strip_system_windows,
)
from sudarshan_core.engines.agentic.synthetic_persona import SyntheticPersona  # noqa: E402
from sudarshan_core.engines.agentic_explorer import _toggle_states  # noqa: E402
from sudarshan_core.sandbox.device_channel import DeviceChannel  # noqa: E402

PKG = "com.example.kyc"


# ─── Which field is this? ────────────────────────────────────────────────────

@pytest.mark.parametrize("caption,expected", [
    ("Mother's Name", "MOTHER_NAME"),
    ("Mother\u2019s Name", "MOTHER_NAME"),      # what a phone keyboard types
    ("Name of Mother", "MOTHER_NAME"),
    ("Mother's Maiden Name", "MOTHER_MAIDEN_NAME"),
    ("Father's / Husband's Name", "FATHER_NAME"),
    ("Name of Father", "FATHER_NAME"),
    ("Husband Name", "SPOUSE_NAME"),
    ("Nominee Name", "NOMINEE_NAME"),
    ("Father's Mobile Number", "PHONE"),
    ("Name as per Aadhaar", "FULL_NAME"),
    ("D.O.B", "DATE_OF_BIRTH"),
    ("DOB (DD/MM/YYYY)", "DATE_OF_BIRTH"),
    ("E-mail", "EMAIL"),
    ("WhatsApp Number", "PHONE"),
    ("Permanent Account Number", "PAN"),
    ("Aadhar Card No", "AADHAAR"),
    ("Flat / House No", "HOUSE_NUMBER"),
    ("Landmark", "LANDMARK"),
    ("Occupation", "OCCUPATION"),
    ("Annual Income", "INCOME"),
    ("Account Holder Name", "ACCOUNT_HOLDER_NAME"),
    ("Bank Name", "BANK_NAME"),
    ("UPI Address", "UPI_ID"),
    ("CVV2", "CARD_CVV"),
    ("Valid Thru (MM/YY)", "CARD_EXPIRY"),
    ("Last 4 digits of card", "CARD_NUMBER"),
    ("Available Limit", "CREDIT_LIMIT"),
    ("Login PIN", "MPIN"),
    ("PIN Code", "PIN_CODE"),
    ("Vehicle Number", "VEHICLE_NUMBER"),
])
def test_captions_name_the_right_field(caption, expected):
    assert classify_field(hint=caption, index=3).field_type.value == expected


@pytest.mark.parametrize("resource_id,expected", [
    ("etMotherName", "MOTHER_NAME"),
    ("input_father_name1", "FATHER_NAME"),
    ("edtPanNumber", "PAN"),
])
def test_resource_ids_are_read_as_words(resource_id, expected):
    assert classify_field(resource_id=resource_id, index=3).field_type.value == expected


# ─── What goes in it? ────────────────────────────────────────────────────────

def _value(field_type: str, vault: CredentialVault) -> str:
    return vault.value_for_field(extract_constraints(field_type=field_type))


def test_every_field_type_has_a_value_of_its_own():
    values = SyntheticPersona().values
    assert [t.value for t in FieldType if t not in values] == []


def test_the_whole_form_describes_one_family():
    vault = CredentialVault()
    p = vault.profile
    mother, father = _value("MOTHER_NAME", vault), _value("FATHER_NAME", vault)
    assert len({p.full_name, mother, father, _value("SPOUSE_NAME", vault)}) == 4
    assert mother.endswith(p.last_name) and father.endswith(p.last_name)
    assert _value("ACCOUNT_HOLDER_NAME", vault) == p.full_name
    assert _value("PIN_CODE", vault) == p.pincode
    house, street = _value("HOUSE_NUMBER", vault), _value("STREET", vault)
    assert p.address == f"{house} {street}, {p.city}"


def test_id_numbers_pass_the_checks_real_forms_make():
    vault = CredentialVault()
    assert re.fullmatch(r"[2-9]\d{11}", _value("AADHAAR", vault))
    assert re.fullmatch(r"[A-Z]{3}P[A-Z]\d{4}[A-Z]", _value("PAN", vault))
    assert re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", _value("IFSC", vault))
    assert re.fullmatch(r"[6-9]\d{9}", _value("PHONE", vault))


# ─── Reading the screen ──────────────────────────────────────────────────────

def _input(hint: str, y: int, text: str = "") -> str:
    return (f'<node class="android.widget.EditText" package="{PKG}" text="{text}" hint="{hint}" '
            f'clickable="true" enabled="true" bounds="[0,{y}][1000,{y + 100}]"/>')


def _screen(body: str, clock: str = "6:21", keyboard: bool = False) -> str:
    ime = ('<node class="android.widget.FrameLayout" package="com.google.android.inputmethod.latin" '
           'bounds="[0,1500][1080,2400]"><node class="android.widget.TextView" text="q" clickable="true" '
           'package="com.google.android.inputmethod.latin" bounds="[0,1600][100,1700]"/></node>')
    return (
        '<?xml version="1.0" encoding="UTF-8"?><hierarchy rotation="0">'
        + (ime if keyboard else "")
        + '<node class="android.widget.FrameLayout" package="com.android.systemui" bounds="[0,0][1080,128]">'
        f'<node class="android.widget.TextView" package="com.android.systemui" text="{clock}" '
        'clickable="true" bounds="[50,1][136,128]"/></node>'
        f'<node class="android.widget.FrameLayout" package="{PKG}" bounds="[0,0][1080,2400]">'
        '<node class="android.widget.TextView" text="KYC Test Form" bounds="[42,166][394,237]"/>'
        f'<node class="android.widget.ScrollView" scrollable="true" package="{PKG}" bounds="[0,275][1080,2337]">'
        f'{body}</node></node></hierarchy>'
    )


def _nodes(xml: str):
    pipeline = PerceptionPipeline.__new__(PerceptionPipeline)
    return pipeline._parse_ui_nodes(strip_system_windows(xml))


def _observe(graph: ExplorationGraph, xml: str):
    nodes = _nodes(xml)
    return graph.observe(
        SimpleNamespace(
            ui_nodes=nodes, ui_xml_raw=xml, activity=f"{PKG}/.Main",
            is_webview=False, screen_hash="", ocr_text="",
        ),
        semantic_type="DATA_ENTRY_FORM", foreground_package=PKG, ownership="TARGET_APP",
    )


def test_the_status_bar_clock_does_not_make_a_new_screen():
    graph = ExplorationGraph(PKG)
    form = _input("Full Name", 400)
    first = _observe(graph, _screen(form, clock="6:21"))
    second = _observe(graph, _screen(form, clock="6:22"))
    assert first.state_id == second.state_id


def test_keyboard_keys_are_not_buttons_of_the_app():
    texts = {n.text for n in _nodes(_screen(_input("Full Name", 400), keyboard=True))}
    assert not texts & {"q", "6:21"}


def test_a_full_screen_system_dialog_is_kept():
    dialog = ('<hierarchy><node package="com.android.systemui" bounds="[0,0][1080,2400]"/>'
              f'<node package="{PKG}" bounds="[0,0][1080,2400]"/></hierarchy>')
    assert "com.android.systemui" in strip_system_windows(dialog)


def test_a_keyboard_only_dump_is_left_for_the_reclaim_step():
    ime = '<hierarchy><node package="com.google.android.inputmethod.latin" bounds="[0,0][1080,900]"/></hierarchy>'
    assert strip_system_windows(ime) == ime


def test_the_toolbar_title_is_not_a_caption_for_a_scrolled_form():
    field = next(n for n in _nodes(_screen(_input("", 280))) if n.is_input)
    assert field.field_label == ""


def test_the_dump_fallback_never_reads_an_earlier_dump():
    """`uiautomator dump` fails while another client is connected; the file it
    left last time belongs to whichever app was analysed before."""
    assert UI_DUMP_COMMAND.startswith("rm -f ")
    assert "&& cat " in UI_DUMP_COMMAND


# ─── Walking the form ────────────────────────────────────────────────────────

BUTTON = (f'<node class="android.widget.Button" package="{PKG}" text="CONTINUE" clickable="true" '
          'enabled="true" bounds="[0,2100][1000,2200]"/>')


def _terms(checked: str) -> str:
    return (f'<node class="android.widget.CheckBox" package="{PKG}" text="I agree to the terms" '
            f'clickable="true" checkable="true" checked="{checked}" enabled="true" '
            'bounds="[0,1950][1000,2050]"/>')


def _next(graph: ExplorationGraph) -> str:
    action = graph.get_next_action(memory=AgentMemory())
    return (action or {}).get("text", "")


def test_a_long_form_is_filled_top_to_bottom_then_agreed_to_then_submitted():
    captions = ["Flat / House No", "Street", "Landmark", "City", "District", "State", "PIN Code"]
    body = "".join(_input(c, 400 + 200 * i) for i, c in enumerate(captions))
    graph = ExplorationGraph(PKG)
    order = []
    for _ in range(len(captions) + 2):
        # Two observations per action, as the live loop makes.
        _observe(graph, _screen(body + _terms("false") + BUTTON))
        state = _observe(graph, _screen(body + _terms("false") + BUTTON))
        order.append(_next(graph))
        for item in state.actionable_elements:
            if item.label == order[-1]:
                item.explored = True
    assert order == captions + ["I agree to the terms", "CONTINUE"]


def test_a_field_this_run_already_filled_is_not_filled_again_after_scrolling():
    issued = get_vault(PKG).value_for_field(extract_constraints(field_type="CITY"))
    graph = ExplorationGraph(PKG)
    state = _observe(graph, _screen(_input("", 280, text=issued) + _input("Occupation", 480)))
    done = [a.label for a in state.actionable_elements if a.action_type == "input" and a.resolved]
    assert len(done) == 1 and _next(graph) == "Occupation"


def test_ticking_a_box_counts_as_a_change():
    before = SimpleNamespace(ui_nodes=_nodes(_screen(_terms("false"))))
    after = SimpleNamespace(ui_nodes=_nodes(_screen(_terms("true"))))
    assert _toggle_states(before) != _toggle_states(after)


# ─── Typing into it ──────────────────────────────────────────────────────────

class _Device:
    """Two stacked fields, addressed the way uiautomator2 addresses them."""

    def __init__(self):
        self.typed = {}

    def __call__(self, instance=None, **_selector):
        top = 400 + 200 * (instance or 0)
        return SimpleNamespace(
            count=2,
            info={"bounds": {"left": 0, "right": 1000, "top": top, "bottom": top + 100}},
            set_text=lambda value: self.typed.__setitem__(instance, value),
        )


def test_text_is_set_by_position_without_a_tap(monkeypatch):
    device = _Device()
    channel = DeviceChannel.__new__(DeviceChannel)
    monkeypatch.setattr(channel, "_device", lambda: device, raising=False)
    assert channel.set_text_at(500, 650, "Meera Menon") is True
    assert device.typed == {1: "Meera Menon"}
    assert channel.set_text_at(500, 1900, "x") is False
