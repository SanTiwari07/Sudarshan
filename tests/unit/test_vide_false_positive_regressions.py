"""
Regressions from a live false positive: a benign calculator (Fossify) was
escalated to FRS 64 "High Risk" as a low-tier VIDE-F001 impersonation of a bank.

Two defects fixed previously:
  * Android resource colours are #AARRGGBB, but were fed to a CSS-style
    #RRGGBBAA parser - Material purple #FF6200EE read as orange #FF6200.
  * A bare digit ("6") in the suspect's strings "reproduced" a whole bank
    label ("Enter 6-Digit MPIN") at token-set ratio 100.

Remaining issue fixed in this audit cycle:
  * VIDE still flagged the calculator at moderate confidence (~0.38) from
    colour palette + generic structure alone, with 0/19 text labels matched.
    The fix is a text-corroboration requirement: palette-only detections must
    not fire when string_score is below MIN_STRING_FOR_COLOR_DETECTION.
"""

import time
import pytest

from sudarshan_core.engines.vide.baseline_store import get_baselines
from sudarshan_core.engines.vide.compare import (
    DETECTION_THRESHOLD,
    MIN_STRING_FOR_COLOR_DETECTION,
    MIN_STRING_EVIDENCE,
    STANDALONE_THRESHOLD,
    compare_profiles,
    names_institution,
)
from sudarshan_core.engines.vide.discriminative import discriminators_for
from sudarshan_core.engines.vide.fuzzy import fuzzy_containment, normalize, shares_any
from sudarshan_core.engines.vide.js_bundle import extract_ui_strings
from sudarshan_core.engines.vide.layout_extractor import (
    _parse_colors_xml,
    android_color_to_rgb_hex,
    extract_from_decode_dir,
)
from sudarshan_core.engines.vide.pipeline import run_vide_analysis
from sudarshan_core.engines.vide.relevance import MAX_LABELS, keep_relevant
from sudarshan_core.engines.vide.ui_profile import UIProfile
from sudarshan_core.engines.vide.baseline_store import InstitutionBaseline, SOURCE_CORPUS


# ── Previously fixed: colour channel order ────────────────────────────────────


def test_android_argb_colours_drop_leading_alpha():
    assert android_color_to_rgb_hex("#FF6200EE") == "#6200ee"
    assert android_color_to_rgb_hex("#FF8C1D18") == "#8c1d18"
    assert android_color_to_rgb_hex("#1B4AA0") == "#1b4aa0"
    assert android_color_to_rgb_hex("#F0A") == "#ff00aa"
    assert android_color_to_rgb_hex("#8F0A") == "#ff00aa"


def test_fully_transparent_android_colours_are_ignored():
    assert android_color_to_rgb_hex("#00FFFFFF") is None
    assert android_color_to_rgb_hex("#0FFF") is None


def test_colors_xml_is_normalised(tmp_path):
    xml = tmp_path / "colors.xml"
    xml.write_text(
        '<resources><color name="purple">#FF6200EE</color>'
        '<color name="clear">#00000000</color></resources>',
        encoding="utf-8",
    )
    assert _parse_colors_xml(xml) == ["#6200ee"]


# ── Previously fixed: bare-digit string matching ──────────────────────────────


def test_bare_digits_do_not_reproduce_a_label():
    score, matched, _ = fuzzy_containment(
        ["Enter 6-Digit MPIN", "Get up to 5,00,000 instantly"], ["6", "5", "="]
    )
    assert score == 0.0 and matched == []
    assert shares_any(["Enter 6-Digit MPIN"], ["6"]) == 0


def test_real_rewording_still_matches():
    score, matched, _ = fuzzy_containment(["Enter 6-Digit MPIN"], ["Enter MPIN"])
    assert matched == ["Enter 6-Digit MPIN"]


# ── Palette-only detection gate ────────────────────────────────────────────────


def _make_sbi_baseline() -> InstitutionBaseline:
    """Minimal InstitutionBaseline sufficient for compare_profiles."""
    profile = UIProfile(
        source="test",
        strings=[
            "YONO SBI", "Enter 6-Digit MPIN", "Login", "Account Balance",
            "Fund Transfer", "View Statement", "Pay Now", "MPIN",
            "Forgot MPIN", "Set New MPIN", "SBI", "NetBanking",
            "Quick Transfer", "Debit Card", "Credit Card", "UPI",
            "Bhim UPI", "Mobile Banking", "Register",
        ],
        colors=["#1b4aa0", "#ffffff", "#f5a623", "#2c3e50"],
    )
    return InstitutionBaseline(
        institution_id="BASE-01-SBI",
        display_name="YONO SBI",
        bank="State Bank of India",
        source=SOURCE_CORPUS,
        profile=profile,
        package_names=["com.sbi.lotus"],
        allowed_signers_sha256=[],
    )


def test_palette_only_suspect_does_not_fire_as_detection():
    """A calculator with bank-like colours but ZERO matching labels must not be detected.

    This is the remaining VIDE false positive from the audit: the Fossify
    Calculator scored confidence >= 0.20 from colours + generic layout with
    0/19 bank text labels reproduced.  The text-corroboration gate (color_only
    guard in compare_profiles) must block the finding.
    """
    calculator_suspect = UIProfile(
        source="test_static",
        # Numeric-keypad strings - none of these appear in the SBI baseline
        strings=["0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
                 "+", "-", "\u00d7", "\u00f7", "=", ".", "CE", "DEL"],
        # Material 3 primary colours - similar to bank palettes
        colors=["#6200ee", "#3700b3", "#ffffff", "#000000"],
    )
    baseline = _make_sbi_baseline()
    result = compare_profiles(calculator_suspect, baseline)

    assert result.detected is False, (
        f"Palette-only detection fired at confidence {result.confidence:.3f} "
        f"with string_score={result.string_jaccard:.3f} (no bank labels matched). "
        f"Evidence: {result.evidence_lines}"
    )


def test_real_clone_with_text_and_colour_still_fires():
    """A clone that reproduces bank text AND brand palette must still be detected."""
    clone_suspect = UIProfile(
        source="test_static",
        strings=[
            "YONO SBI", "Enter 6-Digit MPIN", "Login", "Account Balance",
            "Fund Transfer", "SBI", "UPI",
        ],
        colors=["#1b4aa0", "#f5a623"],  # SBI brand colours
    )
    baseline = _make_sbi_baseline()
    result = compare_profiles(clone_suspect, baseline)

    assert result.detected is True, (
        f"Real clone not detected: confidence={result.confidence:.3f}, "
        f"string_score={result.string_jaccard:.3f}. Evidence: {result.evidence_lines}"
    )


def test_min_string_for_color_detection_constant_is_sane():
    """MIN_STRING_FOR_COLOR_DETECTION must be positive and <= MIN_STRING_EVIDENCE."""
    assert 0 < MIN_STRING_FOR_COLOR_DETECTION <= MIN_STRING_EVIDENCE


# ── Weak matches need the bank's name ─────────────────────────────────────────


def test_generic_login_vocabulary_is_not_a_bank_clone():
    """NewPipe, VLC and a file manager were reported as bank clones on this."""
    suspect = UIProfile(
        source="test_static",
        strings=["Login", "Register", "Quick Transfer", "Downloads", "Playlist"],
        colors=["#1b4aa0", "#f5a623", "#ffffff"],
    )
    result = compare_profiles(suspect, _make_sbi_baseline())

    assert DETECTION_THRESHOLD <= result.confidence < STANDALONE_THRESHOLD
    assert result.detected is False
    assert any("never names" in line for line in result.evidence_lines)


def test_the_same_weak_match_fires_once_it_names_the_bank():
    suspect = UIProfile(
        source="test_static",
        strings=["Login", "Register", "Quick Transfer", "Welcome to SBI rewards"],
        colors=["#1b4aa0", "#f5a623", "#ffffff"],
    )
    result = compare_profiles(suspect, _make_sbi_baseline())

    assert DETECTION_THRESHOLD <= result.confidence < STANDALONE_THRESHOLD
    assert result.detected is True


def test_bank_name_must_be_a_whole_word():
    assert names_institution(_make_sbi_baseline(), ["Pay with SBI today"])
    assert not names_institution(_make_sbi_baseline(), ["sbicycle", "tinysbin"])


def test_the_apache_licence_does_not_name_union_bank():
    union = InstitutionBaseline(
        institution_id="BASE-10-UNION", display_name="Vyom", bank="Union Bank of India",
        package_names=[], allowed_signers_sha256=[], profile=UIProfile(source="test"),
    )
    assert not names_institution(union, ["the union of the acting entity and all others"])
    assert names_institution(union, ["Welcome to Union Bank"])
    assert names_institution(union, ["Union UPI"])
    assert not names_institution(union, ["Union"])


@pytest.mark.parametrize("label", [
    "Axis", "Indie", "Union", "Indus Valley", "Report CSAM", "Donate to MSF", "FSS Guidelines",
])
def test_an_ordinary_word_is_not_a_bank_name(label):
    """A graph has an axis, a music app an indie genre, a charity is called MSF."""
    assert not any(names_institution(b, [label]) for b in get_baselines())


@pytest.mark.parametrize("label", [
    "Axis Bank", "BOB UPI", "INDIE Pay", "Welcome to YONO SBI", "PNB", "com.msf.kbank.mobile",
])
def test_bank_names_are_recognised(label):
    assert any(names_institution(b, [label]) for b in get_baselines())


def test_a_login_page_every_app_has_is_no_bank():
    strings = [
        "Sign In", "Remember Me", "Trouble Login?", "Forgot Password?", "Username", "Password",
        "Login", "Continue", "Statement", "Cards", "Details", "View Details", "Settings",
    ]
    for colors in ([], ["#a20a3a", "#fbbc09"]):
        result = run_vide_analysis(suspect_profile=UIProfile(source="t", strings=strings, colors=colors))
        assert not result["visual_impersonation_detected"]
        assert result["findings"] == []


_LOGIN = ["Login", "User ID", "Password", "Enter 6-Digit PIN", "Enter OTP", "Mobile Number",
          "Forgot Password?"]
_BANKS = [
    "State Bank of India", "HDFC Bank", "ICICI Bank", "Axis Bank", "Bank of Baroda",
    "Punjab National Bank", "Kotak Mahindra Bank", "Union Bank of India",
]
_PAYMENT_APP = [
    "Login", "Enter UPI PIN", "Send Money", "Scan QR", "Check Balance", "Transaction History",
    "Select your Bank", "Mobile Number", "Enter OTP", "Available Balance", "Transfer",
]


@pytest.mark.parametrize("strings, colors", [
    ([*_PAYMENT_APP, *_BANKS], ["#5f259f"]),
    ([*_PAYMENT_APP, "Cashback on HDFC Bank Cards", "10% off with HDFC Bank"], ["#004c8f"]),
    ([f"{bank} reports profit" for bank in _BANKS] + ["Sign in", "Password", "Account"], []),
    # A company login that happens to use HDFC Bank's blue and red.
    (["Welcome Back", "Sign in", "Login", "User ID", "Password", "Enter 6-Digit PIN",
      "Remember me", "Forgot Password?", "Mobile Number", "Enter OTP", "Login to continue",
      "Account", "Unlock"], ["#004c8f", "#ed232a", "#ffffff"]),
    ([*_PAYMENT_APP, "10% Cashback on HDFC Bank Credit Cards", "Flat Rs 100 off with HDFC Bank UPI",
      "HDFC Bank EMI offer", "SBI Card: 5% back"], ["#004c8f"]),
    # A share trading app that takes payments from three banks.
    ([*_LOGIN, "Portfolio", "Available Balance", "Account Number", "IFSC Code", "Transfer Funds",
      "Transaction History", "Profile", "Fixed Deposits", "Beneficiary", "HDFC Bank", "ICICI Bank",
      "Axis Bank", "Set up HDFC Bank UPI AutoPay", "Funds from HDFC Bank reach in 5 minutes"],
     ["#004c8f", "#ed232a", "#ffffff"]),
    # A password manager.
    ([*_LOGIN, "Enter MPIN", "Unlock", "Kotak Net Banking", "Kotak 811", "Kotak Mahindra Bank debit card",
      "SBI", "HDFC Bank", "Account Number", "IFSC Code", "Customer ID"], ["#ed1c24", "#003366"]),
    # A shop's checkout.
    ([*_LOGIN, "Enter 6-Digit MPIN", "Available Balance", "Account Number", "IFSC Code", "Pay Now",
      "Credit Cards", "Net Banking", "UPI", "Pay with HDFC Bank", "HDFC Bank NetBanking", *_BANKS],
     ["#2874f0", "#fb641b"]),
    # A branch finder.
    ([*_LOGIN, "Account Number", "IFSC Code", "HDFC Bank Customer Care", "HDFC Bank Support", *_BANKS],
     ["#004c8f", "#ffffff"]),
    # A loan comparison with a featured bank, and labels any finance app has.
    (["Login", "Mobile Number", "Enter OTP", "Password", "Forgot Password?",
      "Pre-Approved Personal Loan", "View All Transactions", "View Statements", "Credit Cards",
      "Fixed Deposits", "Account Number", "IFSC Code", "Powered by Axis Bank", "Axis Bank Services",
      "Compare Loans"], ["#97144d", "#da1884", "#ffffff"]),
    ([*_LOGIN, "Markets", "News", "Portfolio", "Fixed Deposits", "Credit Cards", "Available Balance",
      "Account Number", "About HDFC Bank", "HDFC Bank Services"], ["#004c8f", "#ffffff"]),
    ([*_PAYMENT_APP, "Powered by ICICI Bank", "ICICI Bank Support", "From ICICI Bank Account"],
     ["#f37021"]),
    ([*_LOGIN, "Available Balance", "Your HDFC Bank Account", "HDFC Bank Account", "From HDFC Bank"],
     ["#004c8f"]),
])
def test_mentioning_banks_is_not_posing_as_one(strings, colors):
    result = run_vide_analysis(suspect_profile=UIProfile(source="t", strings=strings, colors=colors))
    assert not result["visual_impersonation_detected"]
    assert result["findings"] == []


def _screen(*texts):
    nodes = "".join(f'<node class="android.widget.TextView" text="{t}"/>' for t in texts)
    return {"ui_hierarchies": [{"xml": f"<hierarchy>{nodes}</hierarchy>"}]}


_SBI_SCREEN = ("YONO SBI", "State Bank of India", "Login with MPIN", "Enter 6-Digit MPIN", "Username",
               "Password", "Login", "Forgot MPIN")


@pytest.mark.parametrize("dynamic, bank", [
    (_screen(*_SBI_SCREEN), "SBI"),
    (_screen(*(f"Row {i}" for i in range(400)), *_SBI_SCREEN), "SBI"),
    ({"vide_webview_html": [
        "<style>a{color:#f26522;background:#1b4aa0}</style><h1>BOIMobile</h1><h2>Bank of India Mobile "
        "Banking</h2><form><label>User ID</label><input type=text><label>Login PIN</label><input "
        "type=password><label>Enter OTP</label><button>Login</button></form><p>Available Balance</p>"
        "<p>Fund Transfer</p><p>Bank of India Customer Care</p>"]}, "BOI"),
])
def test_a_login_screen_seen_at_runtime_is_recognised(dynamic, bank):
    result = run_vide_analysis(dynamic_result=dynamic)
    assert [f["institution_id"][-3:] for f in result["findings"]] == [bank]


@pytest.mark.parametrize("titles, bank", [
    (("SBI YONO", "SBI Retail Banking", "Verify SBI KYC"), "SBI"),
    (("HDFC Bank Retail", "Verify your HDFC Bank KYC"), "HDFC"),
    (("ICICI Bank iMobile", "ICICI Bank Retail"), "ICICI"),
    (("Axis Bank Open", "Axis Bank Retail Login"), "AXIS"),
    (("Bank of Baroda M-Connect", "BOB Retail Banking"), "BOB"),
    (("PNB Retail Banking", "PNB M-Passbook"), "PNB"),
    (("Bank of India Retail Banking", "Bank of India KYC Update"), "BOI"),
    (("Kotak 811 Savings", "Kotak CRN Login"), "KOTAK"),
    (("IndusInd Bank", "IndusInd Retail Banking"), "INDUS"),
    (("Union Bank Vyom Login", "Union Bank Retail Banking"), "UNION"),
])
def test_headings_a_fake_bank_screen_uses_name_the_bank(titles, bank):
    screen = _screen(*titles, *_LOGIN, "Enter 6-Digit MPIN", "Available Balance", "Fund Transfer")
    findings = run_vide_analysis(dynamic_result=screen)["findings"]
    assert [f["institution_id"].rsplit("-", 1)[-1] for f in findings] == [bank]


def test_a_near_copy_of_every_bank_is_not_named_after_one_mention():
    strings = [
        *_LOGIN, "Enter 6-Digit MPIN", "Portfolio", "Available Balance", "Account Number",
        "IFSC Code", "Transfer Funds", "Transaction History", "View Statements", "Fixed Deposits",
        "Beneficiary", "Customer ID", "HDFC Bank", "ICICI Bank", "Pay Bills", "Accounts", "Profile",
    ]
    profile = UIProfile(source="t", strings=strings, colors=["#004c8f", "#ed232a", "#f37021"])
    findings = run_vide_analysis(suspect_profile=profile)["findings"]
    assert all(f["institution_id"] == "" for f in findings)


def test_naming_other_banks_does_not_hide_a_near_copy():
    corpus = [b for b in get_baselines() if b.source == SOURCE_CORPUS]
    hdfc = next(b for b in corpus if b.institution_id == "BASE-02-HDFC")
    own_labels = discriminators_for(corpus).for_institution(hdfc.institution_id).exclusive_labels()
    texts = [s for s in hdfc.profile.strings if normalize(s) not in own_labels]
    payees = [f"Send to {bank}" for bank in _BANKS if "HDFC" not in bank]
    for own, named in ([], ""), (["Welcome to HDFC Bank", "HDFC Cards"], hdfc.institution_id):
        profile = UIProfile(source="t", strings=[*own, *texts, *payees], colors=hdfc.profile.colors)
        assert [f["institution_id"] for f in run_vide_analysis(suspect_profile=profile)["findings"]] == [named]


@pytest.mark.parametrize("text, named", [
    ("Bank of India", True), ("Welcome to Bank of India", True), ("Reserve Bank of India", False),
    ("State Bank of India", False), ("Central Bank of India Net Banking", False),
])
def test_bank_of_india_is_told_from_banks_named_like_it(text, named):
    boi = next(b for b in get_baselines() if b.institution_id == "BASE-07-BOI")
    assert names_institution(boi, [text]) is named


# ── Resource extraction ──────────────────────────────────────────────────────


def _web_app(tmp_path, files):
    for path, text in files.items():
        file = tmp_path / "assets" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
    return extract_from_decode_dir(tmp_path).strings


_TEN_BANKS = (
    "State Bank of India", "HDFC Bank", "ICICI Bank", "Axis Bank", "Bank of Baroda", "Punjab National Bank",
    "Bank of India", "Kotak Mahindra Bank", "IndusInd Bank", "Union Bank of India",
)
_LOGIN_LABELS = (
    "Login", "User ID", "Password", "Enter OTP", "Mobile Number", "Forgot Password?", "Enter 6-Digit MPIN",
    "Available Balance", "Fund Transfer",
)


@pytest.mark.parametrize("services, colour", [
    (["HDFC Bank Customer Care", "HDFC Bank NetBanking"], "#004c8f"),
    (["HDFC Bank UPI", "HDFC Bank Alerts"], "#004c8f"),
    (["SBI UPI", "SBI NetBanking"], "#280071"),
    (["HDFC Bank Pay", "HDFC Bank NetBanking"], "#004c8f"),
])
def test_an_app_that_lists_banks_may_offer_their_services(services, colour):
    profile = UIProfile(source="t", strings=[*_LOGIN_LABELS, *_TEN_BANKS, *services], colors=[colour])
    assert run_vide_analysis(suspect_profile=profile)["findings"] == []


@pytest.mark.parametrize("names, bank", [
    (["SBI YONO", "SBI Login", "HDFC Bank"], "BASE-01-SBI"),
    (["HDFC Bank", "HDFC Bank Login", "SBI"], "BASE-02-HDFC"),
    (["SBI YONO", "SBI Login", "HDFC Bank", "ICICI Bank", "Axis Bank", "Bank of Baroda"], "BASE-01-SBI"),
])
def test_the_name_of_another_bank_does_not_hide_a_fake_login(names, bank):
    result = run_vide_analysis(suspect_profile=UIProfile(source="t", strings=[*names, *_LOGIN_LABELS]))
    assert [f["institution_id"] for f in result["findings"]] == [bank]


def test_empty_files_and_folders_do_not_hide_the_web_app(tmp_path):
    (tmp_path / "assets/public").mkdir(parents=True)
    dummies = {f"app/{i:03}.css": "" for i in range(100)}
    assert _web_app(tmp_path, {**dummies, "app/main.js": 'a="Enter MPIN"'}) == ["Enter MPIN"]


def test_labels_are_read_as_the_user_sees_them(tmp_path):
    script = r'a="\x53BI Login",b="Enter\u0020MPIN",c="It\x27s"' + ',d="Check Bal\u200bance"'
    strings = _web_app(tmp_path, {"a.js": script, "b.html": "<p>Union&#32;Bank</p>"})
    assert strings == ["SBI Login", "Enter MPIN", "It’s", "Check Balance", "Union Bank"]
    assert normalize("S\u200bBI") == normalize("S\u034fB\ufe0fI\U000e0101") == "sbi"


@pytest.mark.parametrize("script, labels", [
    (r'z=`\\u200b`,a="Enter MPIN"', ["Enter MPIN"]),
    (r"a='SBI\'s YONO Login',b='x\\',c='Sign In'", ["SBI’s YONO Login", "Sign In"]),
    ('a="YONO\\\n SBI",b=`Enter\n    MPIN`', ["YONO SBI", "Enter MPIN"]),
    (r'a="S\u2066BI Login",b="S\udb40\udd00BI PIN",c="\S\BI Pay"', ["SBI Login", "SBI PIN", "SBI Pay"]),
])
def test_escapes_mean_what_they_mean_to_the_browser(tmp_path, script, labels):
    assert _web_app(tmp_path, {"a.js": script}) == labels


def test_labels_are_found_in_page_scripts_and_translations(tmp_path):
    page = r"<SCRIPT type=module>a='S\x42I Login'</SCRIPT><p>Pay Bills</p><script>b=`Enter MPIN`"
    assert _web_app(tmp_path, {"a.html": page, "en.json": '{"home.title": "Check Balance"}'}) == [
        "Pay Bills", "SBI Login", "Enter MPIN", "Check Balance",
    ]


@pytest.mark.parametrize("text", ["<", "<script", "<script>", "</script", "<!--"])
def test_a_broken_page_cannot_stall_the_analysis(tmp_path, text):
    started = time.perf_counter()
    _web_app(tmp_path, {"a.html": text * 100_000, **{f"{i}.js": "" for i in range(2000)}})
    assert time.perf_counter() - started < 10


def test_repeating_one_bank_cannot_push_out_another():
    kept = keep_relevant([*(f"aa Axis Bank {i}" for i in range(400)), "aa axis", "State Bank of India"])
    assert "State Bank of India" in kept


def test_filler_cannot_push_out_the_labels_a_bank_has():
    filler = [f"!{i:04d}" for i in range(5000)]
    kept = keep_relevant([*filler, "Welcome to YONO SBI", "Enter MPIN to login"])
    assert len(kept) == MAX_LABELS
    assert kept[:2] == ["Enter MPIN to login", "Welcome to YONO SBI"]
    bundle = ";".join(f'a="Filler Label {i}"' for i in range(5000)) + ';b="Enter MPIN to login"'
    assert "Enter MPIN to login" in extract_ui_strings(bundle)


def test_labels_in_any_layout_are_read(tmp_path):
    ns = 'xmlns:android="http://schemas.android.com/apk/res/android"'
    for path in [*(f"layout/abc_{i:02}.xml" for i in range(45)), "layout/z.xml", "layout-port/a.xml"]:
        file = tmp_path / "res" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f'<TextView {ns} android:text="{path}"/>', encoding="utf-8")
    assert {"layout/z.xml", "layout-port/a.xml"} <= set(extract_from_decode_dir(tmp_path).strings)


def _resources(tmp_path, **files):
    for folder, body in files.items():
        folder = tmp_path / "res" / folder.replace("_", "-")
        folder.mkdir(parents=True)
        (folder / "strings.xml").write_text(f"<resources>{body}</resources>", encoding="utf-8")
    return extract_from_decode_dir(tmp_path)


def test_a_translation_does_not_replace_the_english_labels(tmp_path):
    """Every app used to be compared in the language that sorts last: Zulu."""
    profile = _resources(
        tmp_path,
        values='<string name="a">Enter MPIN</string>',
        values_zu='<string name="a">Faka i-MPIN</string><string name="b">Phuma</string>',
    )
    assert profile.strings == ["Enter MPIN", "Phuma"]


def test_english_labels_count_when_the_default_language_is_another(tmp_path):
    profile = _resources(
        tmp_path,
        values='<string name="a">Faka i-MPIN</string>',
        values_en_rIN='<string name="a">Enter MPIN</string>',
    )
    assert "Enter MPIN" in profile.strings


def test_both_ways_to_name_an_english_folder_are_known(tmp_path):
    profile = _resources(
        tmp_path,
        values='<string name="a">MPIN darj karen</string>',
        **{"values_b+en+IN": '<string name="a">Enter MPIN</string>'},
    )
    assert "Enter MPIN" in profile.strings


def test_colours_in_any_resource_file_are_read_as_argb(tmp_path):
    drawable = tmp_path / "res" / "drawable"
    drawable.mkdir(parents=True)
    (drawable / "a.xml").write_text('<shape a="#ff1b4aa0" b="#00ffffff"/>', encoding="utf-8")
    assert extract_from_decode_dir(tmp_path).colors == ["#1b4aa0"]
