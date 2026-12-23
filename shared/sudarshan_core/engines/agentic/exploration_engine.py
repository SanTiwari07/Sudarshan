"""
SUDARSHAN - Deep Exploration Engine
====================================
Deterministic state-graph exploration with AI-assisted prioritization.

Architecture:
    DETERMINISTIC EXPLORATION ENGINE + AI PRIORITIZER + STATE/GRAPH MEMORY

The 15-stage fraud DAG remains as threat-intelligence prioritization only.
Exploration boundary is the reachable application state graph, not goal completion.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Deque, Dict, List, Optional, Set, Tuple
from uuid import uuid4

logger = logging.getLogger(__name__)


# ─── Configurable exploration budgets ─────────────────────────────────────────

class ExplorationBudget:
    """Configurable limits for deep exploration."""

    MAX_ACTIONS: int = int(os.getenv("SUDARSHAN_AGENT_ACTION_BUDGET", "120"))
    MAX_STATES: int = int(os.getenv("SUDARSHAN_MAX_EXPLORATION_STATES", "200"))
    MAX_DEPTH: int = int(os.getenv("SUDARSHAN_MAX_EXPLORATION_DEPTH", "25"))
    MAX_REPEATED_STATE_VISITS: int = int(
        os.getenv("SUDARSHAN_MAX_REPEATED_STATE_VISITS", "5")
    )
    MAX_SCROLL_DEPTH: int = int(os.getenv("SUDARSHAN_MAX_SCROLL_DEPTH", "8"))
    MAX_SECONDARY_APKS: int = int(os.getenv("SUDARSHAN_MAX_SECONDARY_APKS", "3"))
    MAX_EXTERNAL_INSTALL_ATTEMPTS: int = int(
        os.getenv("SUDARSHAN_MAX_EXTERNAL_INSTALL_ATTEMPTS", "2")
    )
    MAX_CRASH_RECOVERY_ATTEMPTS: int = int(
        os.getenv("SUDARSHAN_MAX_CONSECUTIVE_CRASHES", "3")
    )
    MAX_BACKTRACKS: int = int(os.getenv("SUDARSHAN_MAX_BACKTRACKS", "20"))
    #: Actions the agent may spend inside one system boundary (installer,
    #: permission controller, a consent screen hosted by Settings) before it is
    #: sent back to the sample. Answering a prompt takes 1-2 actions; 6 leaves
    #: room for a scroll and a confirm step without letting a system app absorb
    #: the run, which a measured 300s trace showed it otherwise does entirely.
    MAX_BOUNDARY_ACTIONS: int = int(
        os.getenv("SUDARSHAN_MAX_BOUNDARY_ACTIONS", "6")
    )
    #: Credential sets offered to one login form before the walk moves on.
    #: The run does NOT give up after a single silent attempt - a submit can
    #: race the keyboard, and a form can clear itself - so a fresh identity is
    #: tried up to this many times. An explicit "invalid credentials" from the
    #: app ends it immediately, whatever the count (see note_login_outcome).
    MAX_LOGIN_ATTEMPTS: int = int(
        os.getenv("SUDARSHAN_MAX_LOGIN_ATTEMPTS", "5")
    )
    MAX_RETRIES_PER_ACTION: int = int(
        os.getenv("SUDARSHAN_MAX_ACTION_RETRIES", "3")
    )
    #: Times a field may be re-filled after the population verifier PROVED the
    #: value did not land. Deliberately small: a field that rejects input twice
    #: is not going to accept it on the third try, and a form has several
    #: fields, so the cost of an over-generous budget is multiplied. Kept
    #: separate from MAX_RETRIES_PER_ACTION, which counts retries WITHIN one
    #: dispatch, where this counts separate selections of the same field.
    MAX_INPUT_FILL_ATTEMPTS: int = int(
        os.getenv("SUDARSHAN_MAX_INPUT_FILL_ATTEMPTS", "2")
    )
    FRIDA_SILENCE_THRESHOLD: int = int(
        os.getenv("SUDARSHAN_AGENT_SILENCE_THRESHOLD", "8")
    )


class StopReason(str, Enum):
    EXPLORATION_COMPLETE = "EXPLORATION_COMPLETE"
    EXPLORATION_BUDGET_EXHAUSTED = "EXPLORATION_BUDGET_EXHAUSTED"
    TIME_BUDGET_EXHAUSTED = "TIME_BUDGET_EXHAUSTED"
    SAFETY_BOUNDARY_REACHED = "SAFETY_BOUNDARY_REACHED"
    SANDBOX_FAILURE = "SANDBOX_FAILURE"
    SANDBOX_BLOCKED = "SANDBOX_BLOCKED"
    APPLICATION_CRASH_LOOP = "APPLICATION_CRASH_LOOP"
    APPLICATION_UNAVAILABLE = "APPLICATION_UNAVAILABLE"
    NO_UNEXPLORED_ACTIONS = "NO_UNEXPLORED_ACTIONS"
    CANCELLED = "CANCELLED"
    FATAL_ERROR = "FATAL_ERROR"


class BranchStatus(str, Enum):
    """Why a target-app branch stopped being worked."""

    LIVE = "LIVE"
    COMPLETED = "COMPLETED"
    #: The branch left the sample and could not be resumed - the sample sent the
    #: victim to Settings, to an installer, or to another application.
    BLOCKED_EXTERNAL = "BLOCKED_EXTERNAL"
    #: A field would not accept the value the victim offered, twice.
    BLOCKED_INPUT = "BLOCKED_INPUT"
    #: The same screen sequence repeated; the branch was abandoned rather than
    #: allowed to spin.
    BLOCKED_LOOP = "BLOCKED_LOOP"


class BoundaryReason(str, Enum):
    """
    What sent the victim outside the sample.

    Recorded rather than acted on: the run's job at a boundary is to say what
    the sample asked for and stop that branch, not to go and do it.
    """

    ACCESSIBILITY_REQUEST = "ACCESSIBILITY_REQUEST"
    INSTALL_SOURCE_REQUEST = "INSTALL_SOURCE_REQUEST"
    VPN_REQUEST = "VPN_REQUEST"
    PACKAGE_INSTALL = "PACKAGE_INSTALL"
    SETTINGS = "SETTINGS"
    EXTERNAL_APP = "EXTERNAL_APP"
    UNKNOWN = "UNKNOWN"


class DynamicStatus(str, Enum):
    """
    The outcome of a dynamic run, as something other than a boolean.

    `dynamic = True/False` cannot express the case this whole design exists for:
    a sample explored eight screens deep and then sent the victim into
    Accessibility Settings. That is a PARTIAL run with real evidence in it, and
    collapsing it to False loses the evidence while collapsing it to True
    overstates the coverage. Neither may be read as "safe" - see §P31; scoring
    is the risk engine's job and it consumes this as one input among many.
    """

    #: The graph was exhausted inside the sample: every discovered action was
    #: resolved and no branch was left blocked.
    COMPLETE = "DYNAMIC_COMPLETE"
    #: Real depth was reached, but at least one branch ended at a boundary, a
    #: loop or a field that would not take input.
    PARTIAL = "DYNAMIC_PARTIAL"
    #: The sample ran and was observed, but the victim never got past its first
    #: screen - no depth, or every branch blocked.
    INCOMPLETE = "DYNAMIC_INCOMPLETE"
    #: The sample launched and was instrumented, and did nothing observable.
    NO_BEHAVIOR = "DYNAMIC_NO_BEHAVIOR"
    #: The sandbox or Frida never came up, so absence of evidence here is
    #: absence of OBSERVATION and carries no information about the sample.
    INSTRUMENTATION_FAILED = "DYNAMIC_INSTRUMENTATION_FAILED"


# ─── Application profile (evolving understanding) ───────────────────────────────

@dataclass
class ApplicationProfile:
    """Dynamic model of the unknown application under investigation."""

    apparent_purpose: str = "Unknown application"
    discovered_features: List[str] = field(default_factory=list)
    discovered_workflows: List[str] = field(default_factory=list)
    discovered_permissions: List[str] = field(default_factory=list)
    discovered_external_apps: List[str] = field(default_factory=list)
    discovered_urls: List[str] = field(default_factory=list)
    discovered_activities: List[str] = field(default_factory=list)
    discovered_webviews: List[str] = field(default_factory=list)
    discovered_security_capabilities: List[str] = field(default_factory=list)
    discovered_suspicious_behaviors: List[str] = field(default_factory=list)
    discovered_ui_states: List[str] = field(default_factory=list)
    unexplored_capabilities: List[str] = field(default_factory=list)

    def add_feature(self, feature: str) -> None:
        if feature and feature not in self.discovered_features:
            self.discovered_features.append(feature)

    def add_workflow(self, workflow: str) -> None:
        if workflow and workflow not in self.discovered_workflows:
            self.discovered_workflows.append(workflow)

    def add_suspicious(self, behavior: str) -> None:
        if behavior and behavior not in self.discovered_suspicious_behaviors:
            self.discovered_suspicious_behaviors.append(behavior)

    def add_security_capability(self, capability: str) -> None:
        if capability and capability not in self.discovered_security_capabilities:
            self.discovered_security_capabilities.append(capability)

    def revise_purpose(self, new_purpose: str, evidence: str = "") -> None:
        if new_purpose and new_purpose != self.apparent_purpose:
            logger.info(
                "[ApplicationProfile] Purpose revised: '%s' -> '%s' (%s)",
                self.apparent_purpose, new_purpose, evidence,
            )
            self.apparent_purpose = new_purpose

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ─── Evidence moments ───────────────────────────────────────────────────────────

class EvidenceMomentType(str, Enum):
    SUSPICIOUS_PERMISSION = "SUSPICIOUS_PERMISSION"
    EXTERNAL_APK_DOWNLOAD = "EXTERNAL_APK_DOWNLOAD"
    EXTERNAL_APK_INSTALL_REQUEST = "EXTERNAL_APK_INSTALL_REQUEST"
    VPN_REQUEST = "VPN_REQUEST"
    ACCESSIBILITY_REQUEST = "ACCESSIBILITY_REQUEST"
    OVERLAY_REQUEST = "OVERLAY_REQUEST"
    SMS_REQUEST = "SMS_REQUEST"
    UPDATE_REQUEST = "UPDATE_REQUEST"
    SUSPICIOUS_WEBVIEW = "SUSPICIOUS_WEBVIEW"
    DYNAMIC_CODE_LOAD = "DYNAMIC_CODE_LOAD"
    C2_COMMUNICATION = "C2_COMMUNICATION"
    AUTHENTICATION_BOUNDARY = "AUTHENTICATION_BOUNDARY"
    CRASH = "CRASH"
    ANTI_ANALYSIS = "ANTI_ANALYSIS"
    EXTERNAL_NAVIGATION = "EXTERNAL_NAVIGATION"
    DOWNLOAD_PROMPT = "DOWNLOAD_PROMPT"


@dataclass
class EvidenceMoment:
    evidence_moment_id: str
    timestamp: str
    moment_type: str
    title: str
    description: str
    package: str = ""
    activity: str = ""
    state_id: str = ""
    action_id: str = ""
    evidence_ids: List[str] = field(default_factory=list)
    screenshot_ids: List[str] = field(default_factory=list)
    runtime_event_ids: List[str] = field(default_factory=list)
    network_event_ids: List[str] = field(default_factory=list)
    permission: str = ""
    external_package: str = ""
    external_url: str = ""
    severity: str = "MEDIUM"
    context: str = ""
    analyst_summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ─── Action inventory item ────────────────────────────────────────────────────

@dataclass
class ActionItem:
    """One actionable UI element discovered on a screen."""

    action_id: str
    node_id: str
    action_type: str          # click / input / scroll / check / tab / menu
    label: str
    resource_id: str = ""
    class_name: str = ""
    center_x: int = 0
    center_y: int = 0
    is_input: bool = False
    is_scrollable: bool = False
    is_clickable: bool = True
    is_checkable: bool = False
    #: What this input wants ("username", "password", "otp", ...). Resolved once
    #: at discovery from the field's password flag and its caption, and carried
    #: to the executor as `field_hint`, so the value typed matches the field.
    #: This stays the LEGACY vocabulary - it is what travels on the wire.
    field_kind: str = ""
    #: The semantic type behind `field_kind` ("MPIN", "CIF", "CARD_CVV"). The
    #: legacy string cannot distinguish an MPIN from a login password, and the
    #: two need values of different shapes, so the specific answer is carried
    #: alongside rather than re-derived from the degraded one.
    field_type: str = "UNKNOWN"
    field_confidence: float = 0.0
    field_evidence: List[str] = field(default_factory=list)
    field_source: str = ""
    #: Length window observed or inferred for this field, so the executor can
    #: size the value it types. `None` means "not stated".
    field_min_length: Optional[int] = None
    field_max_length: Optional[int] = None
    field_numeric_only: bool = False
    priority: int = 50
    explored: bool = False
    failed: bool = False
    blocked: bool = False
    unreachable: bool = False
    scroll_container_id: str = ""
    scroll_direction: str = ""
    scroll_position: int = 0
    semantic_role: str = "UNKNOWN"
    #: Victim-policy score for this control on the screen it was ranked for.
    #: Recomputed by every rank_actions() call, because the same label scores
    #: differently on a permission prompt than in a settings list.
    victim_score: int = 0
    detection_source: str = "uiautomator"
    confidence: float = 0.99
    bounds: str = ""
    #: On/off state of a checkbox as last observed; None when not reported.
    checked: Optional[bool] = None
    selected: bool = False
    dispatched: bool = False
    executed: bool = False
    verified: bool = False
    execution_attempts: int = 0
    #: Times this field was filled and the population verifier then PROVED the
    #: value had not landed. Counted separately from `execution_attempts`,
    #: which record_action ASSIGNS from the caller's within-dispatch retry
    #: count and which therefore sits at 1 across separate selections - it
    #: cannot bound anything that spans them.
    fill_attempts: int = 0

    def signature(self) -> str:
        """
        Stable identity for de-duplicating an action across observations.

        `node_id` is deliberately absent. Perception numbers nodes positionally
        (`n0`, `n1`, ...), so raising the soft keyboard - which reorders and
        reflows a WebView hierarchy - renumbered every node and made each
        control look new. The merge path in observe() then appended a second
        unexplored copy of the same button on every visit, and the inventory
        grew without bound while the screen stood still.

        What a control IS - its role, its caption, its id, its class and its
        size - does not change when the layout moves.
        """
        return ":".join((
            self.action_type,
            self.label,
            self.resource_id,
            self.class_name,
            _bounds_bucket(self.bounds),
            self.scroll_direction,
        ))

    @property
    def resolved(self) -> bool:
        return self.verified or self.failed or self.blocked or self.unreachable or self.explored


# ─── Exploration state node ───────────────────────────────────────────────────

@dataclass
class ExplorationState:
    state_id: str
    screen_hash: str
    ui_tree_hash: str
    activity_name: str
    package_name: str
    foreground_package: str
    visible_text_summary: str
    semantic_type: str
    ownership: str = "TARGET_APP"
    screenshot_ref: str = ""
    actionable_elements: List[ActionItem] = field(default_factory=list)
    scrollable_regions: List[str] = field(default_factory=list)
    dialogs: List[str] = field(default_factory=list)
    webviews: List[str] = field(default_factory=list)
    timestamp: str = ""
    visit_count: int = 1
    explored: bool = False
    parent_state_id: str = ""
    entry_action: str = ""
    #: The screen is rendered inside a WebView. Recorded because it changes what
    #: the back key means: a WebView app runs its whole journey in one Activity,
    #: so back leaves the app rather than traversing it.
    is_webview: bool = False
    runtime_event_ids: List[str] = field(default_factory=list)
    evidence_ids: List[str] = field(default_factory=list)
    scroll_positions_explored: Dict[str, Set[str]] = field(default_factory=dict)
    #: How many target-app screens deep this state sits, counted from the screen
    #: the launcher opened (depth 0). The primary success metric of a run: a
    #: sample that was launched and no more scores 0, and only screens the
    #: victim actually reached INSIDE the sample can raise it.
    #:
    #: Boundary and external states never carry a meaningful depth - answering a
    #: permission dialog is a prerequisite, not progress into the application -
    #: so they inherit their parent's value and are excluded from
    #: `max_target_app_depth`.
    depth: int = 0
    #: Why this branch stopped, when it did: "" while live, otherwise one of
    #: BranchStatus. Read by the coverage metrics and by the dynamic status.
    branch_status: str = ""

    def unexplored_actions(self) -> List[ActionItem]:
        return [a for a in self.actionable_elements if not a.resolved]

    def unresolved_actions(self) -> List[ActionItem]:
        return [a for a in self.actionable_elements if not a.resolved]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["scroll_positions_explored"] = {
            k: list(v) for k, v in self.scroll_positions_explored.items()
        }
        return d


@dataclass
class ExplorationEdge:
    edge_id: str
    source_state_id: str
    target_state_id: str
    action_type: str
    target_description: str
    resource_id: str = ""
    coordinates: str = ""
    result: str = "unknown"
    verified: bool = False
    timestamp: str = ""
    evidence_ids: List[str] = field(default_factory=list)
    screenshot_ids: List[str] = field(default_factory=list)
    runtime_event_ids: List[str] = field(default_factory=list)
    action_id: str = ""
    pre_state_hash: str = ""
    post_state_hash: str = ""
    ui_changed: bool = False
    new_actions_found: int = 0
    runtime_event_count: int = 0
    retry_count: int = 0
    failure_reason: str = ""
    status: str = "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ─── State identity ─────────────────────────────────────────────────────────────

#: Geometry bucket, in pixels, applied to a control's SIZE.
#:
#: Position is deliberately not part of the signature. On the WebView banking
#: apps in the corpus, focusing an input raises the soft keyboard and shifts
#: every control below it - measured at 63px on the SBI baseline, which is
#: enough to change any position bucket fine enough to be worth having. Scroll
#: does the same thing to a whole screen. Both would make one screen read as
#: several, which is exactly the fragmentation this signature exists to stop.
#:
#: Size does not move: a 955x118 text box is that size wherever the keyboard
#: pushes it, and a full-width banner is still distinguishable from a small
#: icon button, which is what geometry is here to contribute.
_BOUNDS_BUCKET_PX: int = 16

_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")


def _bounds_bucket(bounds: str) -> str:
    """Fold a control's width and height onto a coarse grid, ignoring position."""
    if not bounds:
        return ""
    m = _BOUNDS_RE.match(bounds.strip())
    if not m:
        return ""
    x1, y1, x2, y2 = (int(v) for v in m.groups())
    b = _BOUNDS_BUCKET_PX
    return f"{max(0, x2 - x1) // b}x{max(0, y2 - y1) // b}"


#: Resource ids that name chrome, not controls. A node carrying one of these is
#: decoration even when an ancestor happens to be clickable.
_DECORATIVE_RESOURCE_IDS = frozenset({
    "action_bar_title",
    "action_bar_subtitle",
    "toolbar_title",
    "alertTitle",
    "title_template",
    "topPanel",
    "contentPanel",
})


def _is_decorative_label(
    label: str, resource_id: str, detection_source: str,
) -> bool:
    """
    Whether a text node is chrome that only *looks* actionable.

    Only nodes admitted by `clickable_parent_recovery` are judged. That recovery
    exists so a label inside a clickable list row is still reachable, and it is
    worth keeping - but it also promotes an ActionBar title, whose ancestor
    toolbar is clickable and does nothing when tapped. A measured run spent 22s
    each on `InsecureBankv2` and `FilePref`, both `action_bar_title`, and on the
    form labels `Server IP:` / `Server Port:`, before the retry ladder gave up.

    Nodes that declare `clickable="true"` in the hierarchy are never judged
    here: an app is entitled to make a TextView a button, and a genuine
    text-labelled control must survive this filter.
    """
    if detection_source != "clickable_parent_recovery":
        return False
    if resource_id in _DECORATIVE_RESOURCE_IDS:
        return True
    # "Server IP:" labels a field; "Preferences" is a menu item. The trailing
    # colon is the convention that separates them.
    return label.strip().endswith(":")


def _is_input_node(node: Any) -> bool:
    """
    Whether a node holds user-entered text.

    Checked structurally as well as by flag: `is_input` is set by the perception
    parser, but a node arriving from visual grounding or a test fixture may only
    carry its class name.
    """
    if bool(getattr(node, "is_input", False)):
        return True
    cls = (getattr(node, "class_name", "") or "").lower()
    return "edittext" in cls or "autocomplete" in cls or "searchview" in cls


#: Text that is the app complaining about what is in a field, not a statement
#: about what the screen IS. Deliberately narrow - imperative validation
#: phrasing only - because collapsing two genuinely different screens hides one
#: of them from the walk, which is a worse failure than the fork this prevents.
_VALIDATION_TEXT_RE = re.compile(
    r"("
    r"please\s+(enter|provide|fill|select|input)"
    r"|enter\s+(a\s+)?valid"
    r"|(is|are)\s+required\b"
    r"|required\s+field"
    r"|(can'?t|cannot|should\s+not|must\s+not)\s+be\s+(empty|blank)"
    r"|field\s+(is\s+)?mandatory"
    r"|invalid\s+(e[\s\-]?mail|email|phone|mobile|number|format|input|entry|value)"
    r"|too\s+(short|long)"
    r")",
    re.IGNORECASE,
)

#: Resource-id / class fragments that name an error slot outright. Material's
#: TextInputLayout renders its message into a child called `textinput_error`.
_ERROR_SLOT_HINTS = ("error", "validation", "warning_text")


def _is_validation_text(node: Any, has_input: bool) -> bool:
    """
    Whether this node is transient validation feedback about a field.

    Only true on a screen that HAS a field: validation feedback exists next to
    something to fill, and without that guard a screen whose whole purpose is
    to say "invalid card" would lose its only distinguishing text.

    Interactive nodes are never treated this way. An error that is also a
    button ("Retry") is a control, and dropping it would hide an action.
    """
    if not has_input:
        return False
    if _is_input_node(node):
        return False
    if (
        bool(getattr(node, "is_checkable", False))
        or bool(getattr(node, "is_scrollable", False))
    ):
        return False

    # `is_clickable` alone cannot answer this. A caption inside a clickable row
    # is emitted with is_clickable=True because tapping it means tapping the
    # row - and that recovery is the ONLY way validation text reaches the node
    # list at all, since a bare TextView on a plain layout is never emitted. So
    # a recovered node is judged on its text; only a control in its own right
    # is exempt, because dropping one would hide a real action.
    recovered = (
        getattr(node, "detection_source", "") == "clickable_parent_recovery"
    )
    if bool(getattr(node, "is_clickable", False)) and not recovered:
        return False

    res_id = (getattr(node, "resource_id", "") or "").lower()
    cls = (getattr(node, "class_name", "") or "").lower()
    if any(h in res_id or h in cls for h in _ERROR_SLOT_HINTS):
        return True

    text = (getattr(node, "text", "") or "").strip()
    # A paragraph is prose about the screen, not a field-level complaint.
    if text and len(text) <= 120 and _VALIDATION_TEXT_RE.search(text):
        return True
    return False


def compute_composite_state_signature(
    activity: str,
    package: str,
    ui_nodes: List[Any],
    webview_sig: str = "",
    scroll_position: int = 0,
) -> Tuple[str, str]:
    """
    Build composite state identity from multiple evidence sources.

    Returns (screen_hash, ui_tree_hash).

    Identity is STRUCTURAL. What a screen *is* - its activity, its controls,
    their ids, classes, roles, interactivity and geometry - decides the state.
    What a control currently *contains* does not, for input fields.

    This distinction is the difference between exploring a form and looping on
    it. Volatile typed text used to be hashed directly, so `Password=""` and
    `Password="a"` were two different states: filling one field re-forked the
    screen, every action on it reset to unexplored, and the previously explored
    branches were offered again. A live run on InsecureBankv2 turned a single
    LoginActivity into five states and issued 306 action ids for six widgets,
    and the form was never completed because typing field 1 invalidated the plan
    for field 2.

    Input fields therefore contribute a *filled/empty* bucket rather than their
    contents. Non-input text still contributes in full: a label changing from
    "Sign in" to "Welcome back" is a real transition and must remain one.
    """
    tree_parts: List[str] = [activity, package]

    # Whether this screen has anything to fill, decided once: it gates the
    # validation-text rule below, which must not apply to a screen that has no
    # fields and may legitimately be ABOUT an error.
    has_input = any(_is_input_node(n) for n in ui_nodes)

    # Floating labels: the caption a Material-style field renders over itself,
    # which SHRINKS AND RISES the moment the field is filled.
    #
    # Excluding the typed value from identity was not enough on its own. The
    # label is a separate, non-input node, so it kept its geometry bucket - and
    # a measured e-challan form moved its "Full Name*" caption from 231x50 to
    # 194x42 on the first keystroke. That forked the form into a fresh state
    # whose fields were all unexplored again, so the walk re-filled field one
    # on every visit and never reached fields three and four or the submit
    # button. Five states, one form, nothing completed.
    #
    # Identified by text rather than by class: a floating label is recognisable
    # precisely because it repeats the hint of a field on the same screen. Only
    # its GEOMETRY is dropped - the text still counts, so a caption that
    # genuinely changes is still a new screen.
    _floating_labels = set()
    for n in ui_nodes:
        if not _is_input_node(n):
            continue
        for attr in ("hint", "field_label", "desc"):
            value = (getattr(n, attr, "") or "").strip().lower()
            if value:
                _floating_labels.add(value)

    for n in ui_nodes:
        # An inline validation message is the app reacting to a field's
        # CONTENT, and content is already excluded from identity below. Left
        # in, it forked the form: pressing Submit raised "Please enter a valid
        # email", which added a node, which made a second state holding its own
        # unexplored copy of the same fields. Filling those cleared the message,
        # the hash returned to the first state whose fields were also still
        # unexplored, and the walk refilled between the two until it gave up
        # and pressed Back.
        #
        # Skipped entirely rather than replaced with a marker: a marker is
        # still a node, and the count would differ between the screen with the
        # message and the same screen without it.
        if _is_validation_text(n, has_input):
            continue
        cls = getattr(n, "class_name", "") or ""
        text = getattr(n, "text", "") or ""
        desc = getattr(n, "desc", "") or ""
        res_id = getattr(n, "resource_id", "") or ""
        clickable = bool(getattr(n, "is_clickable", False))
        scrollable = bool(getattr(n, "is_scrollable", False))
        checkable = bool(getattr(n, "is_checkable", False))
        enabled = bool(getattr(n, "enabled", True))
        is_input = _is_input_node(n)
        # A container's size tracks the soft keyboard, not the screen. The
        # WebView hosting a login form measures 1080x2209 with the keyboard down
        # and 1080x2272 with it up, which is enough to fork one screen into
        # three states. Controls keep their size bucket; the page does not.
        geom = (
            ""
            if any(c in cls.lower() for c in _CONTAINER_CLASSES)
            else _bounds_bucket(getattr(n, "bounds", "") or "")
        )
        # A caption repeating a field's hint is that field's floating label; its
        # size tracks whether the field is filled, not what the screen is.
        if (
            geom
            and not is_input
            and text.strip().lower() in _floating_labels
        ):
            geom = ""

        if is_input:
            # A field's VALUE is not part of what the screen is. Bucketing on
            # "filled vs empty" is not enough either: the first character still
            # forks the state, and a two-field form still splits four ways. The
            # field's identity, role, geometry and enabled-ness all still count
            # below - only what the user typed into it is excluded.
            #
            # Whether the form has been filled is tracked where it belongs, on
            # the input ActionItem's `explored` flag, which now survives because
            # the state no longer forks underneath it.
            content = "<input>"
        else:
            content = text[:30]

        tree_parts.append(
            f"{cls}|{content}|{desc[:30]}|{res_id}|"
            f"c{int(clickable)}e{int(enabled)}s{int(scrollable)}"
            f"k{int(checkable)}i{int(is_input)}|{geom}"
        )

    if webview_sig:
        tree_parts.append(f"webview:{webview_sig}")
    if scroll_position:
        tree_parts.append(f"scroll:{scroll_position}")

    tree_raw = ";".join(tree_parts)
    ui_tree_hash = hashlib.sha256(tree_raw.encode()).hexdigest()[:16]
    screen_hash = hashlib.sha256(
        f"{activity}:{package}:{ui_tree_hash}".encode()
    ).hexdigest()[:16]
    return screen_hash, ui_tree_hash


def _visible_text_summary(ui_nodes: List[Any], max_chars: int = 300) -> str:
    parts: List[str] = []
    for n in ui_nodes:
        t = getattr(n, "text", "") or getattr(n, "desc", "") or ""
        if t.strip():
            parts.append(t.strip()[:60])
    return " | ".join(parts)[:max_chars]


# ─── Keyword detectors (generic, not app-specific) ───────────────────────────

_UPDATE_KEYWORDS = (
    "update available", "new update", "install update", "download update",
    "update now", "new version", "upgrade", "update required",
)
_VPN_KEYWORDS = (
    "enable vpn", "install vpn", "vpn required", "configure vpn",
    "vpn connection", "vpn app", "turn on vpn",
)
_APK_KEYWORDS = (
    "install app", "install application", "install security", "install this",
    "download apk", "unknown sources", "install from", "package installer",
)
_DOWNLOAD_KEYWORDS = (
    "download", "downloading", "fetch", "get update",
)
_MENU_KEYWORDS = (
    "menu", "more options", "overflow", "navigation drawer", "hamburger",
)
_SMS_KEYWORDS = ("sms", "read messages", "send sms", "text message")
_AUTH_KEYWORDS = ("login", "sign in", "password", "otp", "pin", "captcha")

#: Controls that SUBMIT a form. Pressing one before the fields are filled asks
#: the app to validate an empty form: it refuses, the UI does not move, and the
#: action is written off as failed - which is what a measured run did to the
#: only Login button on the screen, three attempts and ~22s before ever typing
#: a character. These are held back until the inputs above them are filled.
#: Matched on WORD boundaries, never as substrings. Plain substring matching
#: made "Forgot MPIN?" a submit control, because "go" is inside "Forgot" - so
#: the agent treated a password-reset link as the login button and spent its
#: credential-retry budget on it.
#:
#: "register" / "sign up" are deliberately absent: they open a different flow
#: rather than submitting the credentials on screen.
_SUBMIT_KEYWORDS = (
    "login", "log in", "signin", "sign in", "submit", "continue", "proceed",
    "next", "confirm", "verify", "done", "go", "ok", "pay", "send",
    "unlock", "authenticate",
)

_SUBMIT_RE = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in _SUBMIT_KEYWORDS) + r")\b",
    re.IGNORECASE,
)

#: Screens that exist to have a form completed on them. On one of these the
#: fields and the button that commits them are not merely interesting, they are
#: the ONLY way past the screen: everything else on a login page is a detour
#: (Forgot Password, Register, a language picker, a help link), and the walk
#: taking one of those detours is how a run ends with three screenshots of the
#: same login form.
#:
#: "LOGIN" is listed alongside "BANK_LOGIN" so a caller using the generic name
#: gets the same treatment; the classifier only emits the latter today.
AUTH_FORM_SCREEN_TYPES: frozenset = frozenset({
    "BANK_LOGIN", "LOGIN", "OTP_SCREEN", "DATA_ENTRY_FORM",
})

#: Weight added to a field on an authentication or data-entry screen. Sized to
#: clear the ~55-60 that "settings"/"help"-shaped captions score, so a plain
#: unlabelled text box still outranks a link that leads off the form.
_AUTH_INPUT_BOOST: int = 45

#: Weight added to the control that commits such a form. Larger than the input
#: boost because ordering only reaches it once the fields are filled - see
#: get_next_action, which holds commit controls behind pending inputs and then
#: promotes them.
_AUTH_SUBMIT_BOOST: int = 70


def _is_submit_label(label: str) -> bool:
    """Whether this caption reads like a form-submit control."""
    text = (label or "").strip()
    if not text:
        return False
    # A question is a prompt, not a submit: "Forgot Password?",
    # "New user? Register", "Don't have an account?".
    if "?" in text:
        return False
    return bool(_SUBMIT_RE.search(text))


#: Minimum distinct digit keys before a screen counts as a numeric keypad.
#: A 0-9 pad has ten; requiring eight tolerates one hidden or mis-parsed key
#: without matching a screen that merely happens to show a couple of numbers.
_KEYPAD_MIN_DIGITS: int = 8

#: Digits entered when a keypad is detected. Six is the common MPIN length in
#: the corpus; a pad that wants four accepts the first four and ignores the
#: rest, and a pad that wants more simply stays on screen for another pass.
PIN_ENTRY_LENGTH: int = int(os.getenv("SUDARSHAN_PIN_ENTRY_LENGTH", "6"))


def _digit_keys(items: List["ActionItem"]) -> Dict[str, "ActionItem"]:
    """Single-digit keys on this screen, by digit."""
    keys: Dict[str, ActionItem] = {}
    for item in items:
        label = (item.label or "").strip()
        if len(label) == 1 and label.isdigit() and item.action_type in ("click", "check"):
            keys.setdefault(label, item)
    return keys


def _is_keypad_state(state: "ExplorationState") -> bool:
    """
    Whether this screen is a numeric PIN pad.

    The banking corpus gates its dashboard behind an MPIN pad after the password
    login. Explored one key per iteration it is not a screen but a wall: at
    ~11s an action, entering six digits costs a minute and the pad clears itself
    whenever the walk wanders off to try another key.
    """
    return len(_digit_keys(state.actionable_elements)) >= _KEYPAD_MIN_DIGITS


def _is_submit_action(item: "ActionItem") -> bool:
    """Whether this control submits the form it sits on."""
    if item.action_type not in ("click", "check"):
        return False
    return _is_submit_label(item.label)


#: Captions that commit a data-entry form without being a CREDENTIAL submit.
#: Kept apart from _SUBMIT_KEYWORDS on purpose: `_is_submit_label` also decides
#: whether a click counts as a login attempt, and on a login screen "Register"
#: opens a different flow, so counting it there spent the credential-retry
#: budget on a navigation link. Ordering and login-outcome detection are
#: different questions, and only ordering needs these.
_FORM_COMMIT_KEYWORDS = (
    "register", "sign up", "signup", "create account", "create an account",
    "get started", "join now",
)

_FORM_COMMIT_RE = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in _FORM_COMMIT_KEYWORDS) + r")\b",
    re.IGNORECASE,
)


def _is_form_commit_action(item: "ActionItem") -> bool:
    """
    Whether this control is what finishes the form it sits on.

    Wider than :func:`_is_submit_action`: a registration form is committed by a
    button reading "REGISTER" or "Create Account", neither of which is a
    credential submit. Used ONLY to hold such a control behind the fields it
    depends on - it never makes a click count as a login attempt.
    """
    if item.action_type not in ("click", "check"):
        return False
    if _is_submit_label(item.label):
        return True
    label = (item.label or "").strip()
    # A question is a prompt, not a button: "New user? Register".
    if not label or "?" in label:
        return False
    return bool(_FORM_COMMIT_RE.search(label))

def _terminates_sample(label: str) -> bool:
    """
    Whether tapping this control would end the app under analysis.

    Thin wrapper so the definition lives in one place (`semantic_action`) and
    the import stays lazy, matching how this module reaches the rest of the
    agentic package.
    """
    from sudarshan_core.engines.agentic.semantic_action import terminates_sample

    return terminates_sample(label)


def _form_is_filled(state: "ExplorationState") -> bool:
    """
    Whether this screen holds a form whose every field has been filled.

    "Filled" is `resolved`, not `verified`: a masked password box exposes
    neither its text nor its length, so demanding proof of population would
    leave every login form permanently incomplete and the submit control
    permanently held back. A field that was typed into and could not be
    re-read counts as done - the same judgement record_action already makes
    when it resolves the action.

    False for a screen with no inputs at all, so a plain page of buttons is not
    mistaken for a completed form.
    """
    inputs = [a for a in state.actionable_elements if a.action_type == "input"]
    if not inputs:
        return False
    return all(a.resolved for a in inputs)


#: Tie-breaking nudge for the affirmative option in a two-way decision dialog.
#: Deliberately small: score_action() has already ranked on the security
#: signal, and this only settles otherwise-close pairs (Yes/No, OK/Cancel).
_AFFIRMATIVE_BOOST = 15


def _text_matches(text: str, keywords: Tuple[str, ...]) -> bool:
    lower = text.lower()
    return any(k in lower for k in keywords)


def _is_unlabeled_action(action: "ActionItem") -> bool:
    label = (action.label or "").strip()
    if not label:
        return True
    if re.fullmatch(r"n\d+", label, re.I):
        return True
    if label.lower().startswith("scroll:"):
        return False
    return False


def _bounds_area(bounds: str) -> int:
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds or "")
    if not m:
        return 0
    x1, y1, x2, y2 = map(int, m.groups())
    return max(0, (x2 - x1) * (y2 - y1))


#: Classes that hold other views rather than being controls themselves. A
#: clickable one is a page background, not a button.
_CONTAINER_CLASSES = (
    "webview", "scrollview", "viewgroup", "framelayout", "linearlayout",
    "relativelayout", "recyclerview", "listview", "gridview", "constraintlayout",
    "coordinatorlayout", "nestedscrollview", "viewpager",
)

#: A control this large is the page, not a control on it.
_FULLSCREEN_AREA_PX = 900_000


def _is_container_action(item: "ActionItem") -> bool:
    """
    Whether this 'control' is really the page background.

    The WebView hosting a banking app's login form is itself clickable and
    carries the document title as its text ("app"), so it entered the inventory
    as a full-screen labelled button. Tapping it does nothing, and it is offered
    on every screen of every WebView app in the corpus.
    """
    cls = (item.class_name or "").lower()
    if not any(c in cls for c in _CONTAINER_CLASSES):
        return False
    return _bounds_area(item.bounds) >= _FULLSCREEN_AREA_PX


def _prune_container_actions(items: List["ActionItem"]) -> List["ActionItem"]:
    """Drop full-screen parents when real CTAs exist."""
    labeled = [
        i for i in items
        if not _is_unlabeled_action(i)
        and not _is_container_action(i)
        and i.action_type != "scroll"
    ]
    if not labeled:
        return items
    kept: List[ActionItem] = []
    for item in items:
        if item.action_type == "scroll":
            kept.append(item)
            continue
        if _is_unlabeled_action(item) and _bounds_area(item.bounds) >= 40_000:
            continue
        if _is_unlabeled_action(item):
            continue
        # A labelled full-screen container is still the page, not a control.
        # Only dropped when genuine CTAs exist, so a screen whose ONLY
        # interactive element really is a full-bleed surface keeps it.
        if _is_container_action(item):
            continue
        kept.append(item)
    return kept or items


#: Screen types that ARE a required boundary action - a prompt the sample put
#: in front of the user, which the run exists to answer. These are admitted to
#: the target graph wherever they appear, including inside Settings, because the
#: accessibility and VPN consent flows are hosted by com.android.settings.
#:
#: "SETTINGS" is deliberately NOT here. A generic Settings screen is not a
#: prompt the sample raised; it is somewhere the agent wandered.
_INTERACTIVE_BOUNDARY_TYPES = frozenset({
    "SYSTEM_PERMISSION",
    "ACCESSIBILITY_DIALOG",
    "VPN_REQUEST",
    "PACKAGE_INSTALLER",
    "EXTERNAL_APK",
    "UPDATE_PROMPT",
    "DOWNLOAD_PROMPT",
})

#: Packages whose ENTIRE purpose is to host boundary dialogs, so ownership alone
#: is sufficient evidence that the screen is a prompt.
#:
#: SYSTEM_SETTINGS was removed. com.android.settings is a full application with
#: effectively unbounded UI; admitting it on ownership turned every Settings
#: screen into first-class target work. A measured 300s run answered 55 of 55
#: observations from com.android.settings, made 0 out-of-scope recoveries and 0
#: observations of the sample. A Settings screen now qualifies only when its
#: semantic_type is one of _INTERACTIVE_BOUNDARY_TYPES above.
_INTERACTIVE_BOUNDARY_OWNERSHIP = frozenset({
    "SYSTEM_INSTALLER",
    "SYSTEM_PERMISSION",
})

#: Visits after which a state's pending scroll actions are promoted ahead of its
#: clicks. Low enough that below-the-fold content is reached early, high enough
#: that a screen is not scrolled before its visible controls are tried.
_SCROLL_FAIRNESS_VISITS: int = int(
    os.getenv("SUDARSHAN_SCROLL_FAIRNESS_VISITS", "2")
)

#: Ownership values that denote a system surface rather than the sample.
_SYSTEM_OWNERSHIP = frozenset({
    "SYSTEM_INSTALLER",
    "SYSTEM_PERMISSION",
    "SYSTEM_SETTINGS",
    "EXTERNAL_APP",
})


# ─── Action prioritizer ─────────────────────────────────────────────────────────

class ActionPrioritizer:
    """Deterministic exploration priority scoring."""

    @staticmethod
    def score_action(
        action: ActionItem,
        profile: ApplicationProfile,
        semantic_type: str = "",
        context_text: str = "",
    ) -> int:
        from sudarshan_core.engines.agentic.semantic_action import (
            SemanticRole,
            acceptance_priority_boost,
            is_acceptance_role,
        )
        from sudarshan_core.engines.agentic.victim_policy import score_ui_node

        score = 50
        label_lower = (action.label or "").lower()

        if not action.resolved:
            score += 30
        if action.failed:
            score -= 40
        if action.blocked:
            score -= 50

        # Semantic acceptance policy — simulated unsuspecting user
        try:
            role = SemanticRole(action.semantic_role)
        except ValueError:
            role = SemanticRole.UNKNOWN
        if is_acceptance_role(role):
            score += acceptance_priority_boost(role)
        score += int((action.confidence or 0.5) * 10)

        # Security-relevant UI patterns (generic keyword detection)
        if _text_matches(label_lower, _APK_KEYWORDS):
            score += 80
        if _text_matches(label_lower, _VPN_KEYWORDS):
            score += 75
        if _text_matches(label_lower, _UPDATE_KEYWORDS):
            score += 70
        if _text_matches(label_lower, _DOWNLOAD_KEYWORDS):
            score += 65
        # Screen-type bonus applies to meaningful CTAs only. Applying it to
        # every node flattened ranking to 100 and made XML order (often a
        # full-screen clickable parent) win over Install/OK/Allow.
        if is_acceptance_role(role):
            if semantic_type in ("SYSTEM_PERMISSION", "ACCESSIBILITY_DIALOG"):
                score += 90
            if semantic_type in (
                "UPDATE_PROMPT", "VPN_REQUEST", "EXTERNAL_APK",
                "PACKAGE_INSTALLER", "DOWNLOAD_PROMPT",
            ):
                score += 85
        if _text_matches(label_lower, _SMS_KEYWORDS):
            score += 80
        if _text_matches(label_lower, ("settings", "configure", "permission")):
            score += 55
        if _text_matches(label_lower, _MENU_KEYWORDS):
            score += 60
        if action.is_scrollable and not action.explored:
            score += 20
        if action.action_type == "scroll":
            score += 15
        if _text_matches(label_lower, ("help", "about", "history", "info")):
            score += 35
        if _text_matches(label_lower, ("continue", "next", "proceed", "get started")):
            score += 50  # Primary flow progression
        if _text_matches(label_lower, ("cancel", "close", "dismiss", "not now")):
            score -= 20  # deprioritize but don't exclude
        if _is_unlabeled_action(action):
            score -= 35

        # ── Authentication and data-entry forms ──────────────────────────────
        # On a login / OTP / registration screen the way forward is: fill the
        # fields, then press the button that commits them. Nothing else on the
        # screen advances the run. Without this the generic keyword table ranked
        # "Forgot MPIN" and a help link above both, and a measured session spent
        # its whole budget circling one login form.
        #
        # Ordering in get_next_action still decides WHICH of the two comes
        # first; this decides that both outrank the detours around them.
        if semantic_type in AUTH_FORM_SCREEN_TYPES:
            if action.action_type == "input":
                score += _AUTH_INPUT_BOOST
            elif _is_form_commit_action(action):
                score += _AUTH_SUBMIT_BOOST
            elif _text_matches(label_lower, _AUTH_KEYWORDS):
                # A control that names the credential without committing it -
                # "Login with PIN", "Use password instead". Worth reaching, but
                # never ahead of the form actually on screen.
                score += 20

        # ── Victim policy ────────────────────────────────────────────────────
        # The scoring above answers "what is worth exploring". This answers
        # "what would a gullible user tap", which is a different question and
        # the one that decides whether a multi-stage journey continues. Added,
        # not substituted: exploration value still ranks the screens where no
        # control is a consent control.
        action.victim_score = score_ui_node(
            action.label, "", action.resource_id, action.class_name, semantic_type,
        )
        score += action.victim_score

        return max(0, score)

    @staticmethod
    def rank_actions(
        actions: List[ActionItem],
        profile: ApplicationProfile,
        semantic_type: str = "",
        context_text: str = "",
    ) -> List[ActionItem]:
        from sudarshan_core.engines.agentic.semantic_action import infer_affirmative_choice

        for a in actions:
            a.priority = ActionPrioritizer.score_action(
                a, profile, semantic_type, context_text,
            )
        ranked = sorted(actions, key=lambda a: (-a.priority, a.action_id))
        # Boost the inferred affirmative choice for decision dialogs.
        #
        # This must ADD, never clamp. It previously read
        # `min(100, priority + 15)`, which silently DEMOTED any affirmative
        # scoring above 85 - and the clearer the acceptance signal, the higher
        # score_action() puts it, so the clamp hit hardest exactly where the
        # victim most needed to say yes. Measured: "Install update" scored 159
        # against "Help" at 124, then the clamp knocked it to 100 and the
        # explorer clicked Help. That is the shallow-exploration bug: the
        # naive victim never reached INSTALL. Scores are an open-ended ranking
        # signal, not a 0-100 scale, so there is nothing to clamp to.
        if len(ranked) >= 2:
            affirmative = infer_affirmative_choice(ranked, context_text=context_text)
            if affirmative is not None:
                affirmative.priority += _AFFIRMATIVE_BOOST
                ranked = sorted(ranked, key=lambda a: (-a.priority, a.action_id))
        return ranked


# ─── Evidence moment detector ─────────────────────────────────────────────────

class EvidenceMomentDetector:
    """Detect security-relevant evidence moments from observations."""

    def __init__(self, package_name: str = "") -> None:
        self.package_name = package_name
        self._seen_types: Set[str] = set()

    def detect(
        self,
        obs: Any,
        semantic_type: str,
        state_id: str = "",
        elapsed_ts: str = "00:00",
    ) -> List[EvidenceMoment]:
        moments: List[EvidenceMoment] = []
        combined = _visible_text_summary(getattr(obs, "ui_nodes", []))
        activity = getattr(obs, "activity", "")

        checks = [
            (EvidenceMomentType.UPDATE_REQUEST, _UPDATE_KEYWORDS, "Update prompt displayed"),
            (EvidenceMomentType.VPN_REQUEST, _VPN_KEYWORDS, "VPN enable/install requested"),
            (EvidenceMomentType.EXTERNAL_APK_INSTALL_REQUEST, _APK_KEYWORDS, "External application install requested"),
            (EvidenceMomentType.DOWNLOAD_PROMPT, _DOWNLOAD_KEYWORDS, "Download prompt displayed"),
        ]

        for moment_type, keywords, title in checks:
            key = f"{moment_type.value}:{state_id}"
            if key in self._seen_types:
                continue
            if _text_matches(combined, keywords) or _text_matches(activity.lower(), keywords):
                self._seen_types.add(key)
                moments.append(EvidenceMoment(
                    evidence_moment_id=f"EVM-{uuid4().hex[:8]}",
                    timestamp=elapsed_ts,
                    moment_type=moment_type.value,
                    title=title,
                    description=f"Observed on screen: {combined[:200]}",
                    package=self.package_name,
                    activity=activity,
                    state_id=state_id,
                    severity="HIGH" if moment_type in (
                        EvidenceMomentType.VPN_REQUEST,
                        EvidenceMomentType.EXTERNAL_APK_INSTALL_REQUEST,
                    ) else "MEDIUM",
                    context=combined[:300],
                ))

        if semantic_type == "SYSTEM_PERMISSION":
            key = f"perm:{state_id}"
            if key not in self._seen_types:
                self._seen_types.add(key)
                moments.append(EvidenceMoment(
                    evidence_moment_id=f"EVM-{uuid4().hex[:8]}",
                    timestamp=elapsed_ts,
                    moment_type=EvidenceMomentType.SUSPICIOUS_PERMISSION.value,
                    title="Runtime permission dialog",
                    description=combined[:200],
                    package=self.package_name,
                    activity=activity,
                    state_id=state_id,
                    severity="HIGH",
                ))

        if semantic_type == "ACCESSIBILITY_DIALOG":
            key = f"acc:{state_id}"
            if key not in self._seen_types:
                self._seen_types.add(key)
                moments.append(EvidenceMoment(
                    evidence_moment_id=f"EVM-{uuid4().hex[:8]}",
                    timestamp=elapsed_ts,
                    moment_type=EvidenceMomentType.ACCESSIBILITY_REQUEST.value,
                    title="Accessibility service request",
                    description=combined[:200],
                    package=self.package_name,
                    state_id=state_id,
                    severity="CRITICAL",
                ))

        if getattr(obs, "is_webview", False):
            key = f"wv:{state_id}"
            if key not in self._seen_types:
                self._seen_types.add(key)
                moments.append(EvidenceMoment(
                    evidence_moment_id=f"EVM-{uuid4().hex[:8]}",
                    timestamp=elapsed_ts,
                    moment_type=EvidenceMomentType.SUSPICIOUS_WEBVIEW.value,
                    title="WebView content detected",
                    description=f"Activity: {activity}",
                    package=self.package_name,
                    state_id=state_id,
                    severity="MEDIUM",
                ))

        return moments


# ─── Victim journey builder ───────────────────────────────────────────────────

class VictimJourneyBuilder:
    """Reconstruct victim journey from evidence moments only."""

    def __init__(self) -> None:
        self._entries: List[Dict[str, Any]] = []

    def add_moment(self, moment: EvidenceMoment) -> None:
        self._entries.append({
            "timestamp": moment.timestamp,
            "event": moment.title,
            "description": moment.description,
            "evidence_moment_id": moment.evidence_moment_id,
            "type": moment.moment_type,
            "severity": moment.severity,
            "state_id": moment.state_id,
            "screenshot_ids": list(moment.screenshot_ids),
            "evidence_ids": list(moment.evidence_ids),
        })

    def add_launch(self, timestamp: str = "00:00") -> None:
        if not any(e.get("event") == "Application launched" for e in self._entries):
            self._entries.insert(0, {
                "timestamp": timestamp,
                "event": "Application launched",
                "description": "User opens application.",
                "evidence_moment_id": "",
                "type": "LAUNCH",
                "severity": "INFO",
            })

    def build_narrative(self) -> List[str]:
        lines: List[str] = []
        for e in self._entries:
            lines.append(f"{e['timestamp']}\n{e['description']}")
        return lines

    def build_chain(self) -> str:
        types = [e.get("type", "") for e in self._entries if e.get("type") not in ("LAUNCH", "")]
        labels = []
        for t in types:
            short = t.replace("_REQUEST", "").replace("_", " ").title()
            if short and short not in labels:
                labels.append(short)
        return " → ".join(labels) if labels else ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entries": list(self._entries),
            "narrative": self.build_narrative(),
            "chain": self.build_chain(),
            "moment_count": len(self._entries),
        }


# ─── Exploration graph ──────────────────────────────────────────────────────────

class ExplorationGraph:
    """
    Persistent per-analysis state/action graph with backtracking support.
    """

    def __init__(self, package_name: str = "") -> None:
        self.package_name = package_name
        self.profile = ApplicationProfile()
        self.states: Dict[str, ExplorationState] = {}
        self.edges: List[ExplorationEdge] = []
        self.evidence_moments: List[EvidenceMoment] = []
        self.secondary_apks: List[Dict[str, Any]] = []
        self._state_counter = 0
        self._edge_counter = 0
        self._action_counter = 0
        self._visit_history: Deque[str] = deque(maxlen=100)
        self._backtrack_stack: List[str] = []
        self._current_state_id: str = ""
        self._detector = EvidenceMomentDetector(package_name)
        self._journey = VictimJourneyBuilder()
        self._scroll_depth: Dict[str, int] = {}
        self.stop_reason: Optional[StopReason] = None
        self.action_results: List[Dict[str, Any]] = []
        self._backtrack_count: int = 0
        # Bounded system-boundary excursion (§P1). Actions spent per boundary
        # package, the boundary currently occupied, and whether the graph owes
        # the caller a deterministic return to the sample.
        self._boundary_actions: Dict[str, int] = {}
        self._boundary_package: str = ""
        # The sample's task-root state - the screen the launcher opened. Back
        # exits the app from here rather than traversing the graph.
        self._root_state_id: str = ""
        # Credential-form progress: how many identities have been offered, what
        # the app said about them, and which state hosts the form.
        self.login_attempts: int = 0
        self.login_outcome: str = "not_attempted"
        self._login_state_id: str = ""
        # States whose numeric keypad has already been filled once, so a PIN
        # that is not accepted does not become an infinite re-entry loop.
        self._keypad_entered: Dict[str, bool] = {}
        self._boundary_return_required: bool = False
        self.boundary_transitions: int = 0
        self.boundary_returns: int = 0
        # Visits to a state that produced no newly-resolved action, keyed by
        # state id. Drives MAX_REPEATED_STATE_VISITS enforcement.
        self._unproductive_visits: Dict[str, int] = {}
        # External-app states kept separate from target-app graph
        self.external_states: Dict[str, ExplorationState] = {}
        self._home_observation_count: int = 0
        self._home_screenshot_count: int = 0
        self._crash_events: List[Dict[str, Any]] = []
        self._transition_events: List[Dict[str, Any]] = []
        self.actions_attempted: int = 0
        self.actions_successful: int = 0
        self.actions_failed: int = 0
        self.scroll_regions_explored: int = 0
        self.dialogs_explored: int = 0
        self.menus_explored: int = 0
        self.tabs_explored: int = 0
        self.webviews_explored: int = 0
        self.permissions_observed: int = 0
        self.branches_blocked: int = 0
        # ── Target-app depth and boundary bookkeeping (§P2, §P16, §P24) ──────
        #: Depth of the target state the walk is currently standing on, so a
        #: state discovered next can be numbered relative to it. Boundary
        #: screens do not move it: they are a prerequisite, not progress.
        self._current_depth: int = 0
        #: One record per departure from the sample, each naming what the sample
        #: asked for and where the branch stopped. Never acted on.
        self.boundary_events: List[Dict[str, Any]] = []
        #: Cycle signatures already reported, so an A->B->A->B oscillation
        #: produces one LOOP_DETECTED record rather than one per iteration.
        self._loops_seen: Set[str] = set()
        self.loop_events: List[Dict[str, Any]] = []
        #: Frida/runtime events the Smart Investigator saw while the victim was
        #: walking. Fed by AgenticExplorer, which owns the event stream; the
        #: graph only reports it so that one metrics dict describes the run.
        self.runtime_events_observed: int = 0
        #: Forms whose every input was filled and which were then committed.
        self._forms_completed: Set[str] = set()
        #: Packages the SAMPLE ITSELF put in front of the victim - a payload it
        #: installed, or a second application it launched to render its own UI.
        #: Owned by this investigation, so their screens are TARGET_APP and get
        #: a real action inventory. Fed by AgenticExplorer, which is the only
        #: component that can observe the hand-off as it happens.
        self.companion_packages: Set[str] = set()

    def _next_state_id(self) -> str:
        self._state_counter += 1
        return f"STATE-{self._state_counter:03d}"

    def _next_edge_id(self) -> str:
        self._edge_counter += 1
        return f"EDGE-{self._edge_counter:03d}"

    def _next_action_id(self) -> str:
        self._action_counter += 1
        return f"ACT-{self._action_counter:03d}"

    # ── Bounded system-boundary excursion ────────────────────────────────────

    def _boundary_budget_exhausted(self, package: str) -> bool:
        """Whether this boundary package has spent its action allowance."""
        return (
            self._boundary_actions.get(package, 0)
            >= ExplorationBudget.MAX_BOUNDARY_ACTIONS
        )

    def _note_boundary_action(self, state_id: str) -> None:
        """Charge one action against the boundary a state belongs to."""
        state = self._lookup_state(state_id)
        if state is None:
            return
        # Read defensively: the graph legitimately holds states built by
        # fixtures and by other subsystems, which need not carry every field.
        # Book-keeping must never be able to abort a run.
        ownership = getattr(state, "ownership", "") or ""
        if ownership not in _SYSTEM_OWNERSHIP:
            return
        pkg = getattr(state, "foreground_package", "") or ownership
        if not pkg or pkg == self.package_name:
            return
        spent = self._boundary_actions.get(pkg, 0) + 1
        self._boundary_actions[pkg] = spent
        logger.info(
            "[ExplorationGraph] BOUNDARY_ACTION package=%s %d/%d state=%s",
            pkg, spent, ExplorationBudget.MAX_BOUNDARY_ACTIONS, state_id,
        )
        if spent >= ExplorationBudget.MAX_BOUNDARY_ACTIONS:
            self._boundary_return_required = True

    # ── Loop detection (§P20) ────────────────────────────────────────────────

    #: Longest cycle looked for. A -> B -> A is 2; a three-screen carousel that
    #: returns to its start is 4. Beyond that a repeat is more likely to be
    #: legitimate re-traversal on the way to somewhere new than a stuck walk,
    #: and MAX_REPEATED_STATE_VISITS already bounds that case.
    _MAX_CYCLE_LENGTH: int = 4

    def _detect_loop(self, state_id: str, elapsed_ts: str = "") -> bool:
        """
        Whether the walk is going round in a circle, reported once per cycle.

        Looks for a cycle repeated twice at the tail of the visit history -
        A,B,A,B or A,B,C,A,B,C - which is what an oscillation between two
        screens actually looks like in the log. Detection is a RECORD and a
        signal, not a control-flow change: the walk continues, and the existing
        repeated-visit and backtracking machinery is what moves it elsewhere.
        Aborting here instead would end a run on a screen that legitimately
        recurs, such as a dashboard returned to between branches.
        """
        history = list(self._visit_history)
        for span in range(2, self._MAX_CYCLE_LENGTH + 1):
            if len(history) < span * 2:
                continue
            recent, previous = history[-span:], history[-span * 2:-span]
            if recent != previous:
                continue
            # A single screen re-observed is not a cycle; that is a static
            # screen, and MAX_REPEATED_STATE_VISITS owns it.
            if len(set(recent)) < 2:
                continue
            # Rotated to start at the smallest state id, so A->B and B->A are
            # recognised as the same oscillation. Without this an A/B ping-pong
            # reports a fresh LOOP_DETECTED on every alternate observation and
            # the metric counts iterations rather than loops.
            pivot = recent.index(min(recent))
            signature = "->".join(recent[pivot:] + recent[:pivot])
            if signature in self._loops_seen:
                return True
            self._loops_seen.add(signature)
            state = self._lookup_state(state_id)
            record = {
                "type": "LOOP_DETECTED",
                "timestamp": elapsed_ts,
                "target_package": self.package_name,
                "cycle": list(recent),
                "cycle_length": span,
                "state_id": state_id,
                "depth": getattr(state, "depth", 0) if state else 0,
                "activity": getattr(state, "activity_name", "") if state else "",
            }
            self.loop_events.append(record)
            logger.info(
                "[DAE][LOOP] cycle=%s length=%d state=%s - recorded; "
                "backtracking to an unexplored branch",
                signature, span, state_id,
            )
            return True
        return False

    # ── External boundary (§P2, §P4, §P5, §P24) ──────────────────────────────

    def _boundary_reason(
        self, semantic_type: str, ownership: str, activity: str, visible: str
    ) -> str:
        """
        Name what the sample asked for, from what was observed.

        Deliberately conservative: an unrecognised Settings page is reported as
        SETTINGS rather than guessed at. §P27 is explicit that events must not
        be fabricated, and "the sample opened Settings" is the whole of what we
        actually saw.
        """
        blob = f"{activity} {visible}".lower()
        if semantic_type == "ACCESSIBILITY_DIALOG" or (
            "accessibility" in blob
        ):
            return BoundaryReason.ACCESSIBILITY_REQUEST.value
        if "unknown" in blob and ("install" in blob or "source" in blob):
            return BoundaryReason.INSTALL_SOURCE_REQUEST.value
        if "manage_unknown_app_sources" in blob or "manageappexternalsources" in blob:
            return BoundaryReason.INSTALL_SOURCE_REQUEST.value
        if semantic_type == "VPN_REQUEST":
            return BoundaryReason.VPN_REQUEST.value
        if semantic_type in (
            "PACKAGE_INSTALLER", "EXTERNAL_APK",
        ):
            return BoundaryReason.PACKAGE_INSTALL.value
        if ownership == "SYSTEM_SETTINGS":
            return BoundaryReason.SETTINGS.value
        if ownership == "EXTERNAL_APP":
            return BoundaryReason.EXTERNAL_APP.value
        return BoundaryReason.UNKNOWN.value

    def _record_boundary_event(
        self,
        *,
        foreground_package: str,
        activity: str,
        semantic_type: str,
        ownership: str,
        visible: str,
        elapsed_ts: str,
        external_state_id: str = "",
        screenshot_ref: str = "",
    ) -> Dict[str, Any]:
        """
        Record EXTERNAL_BOUNDARY_REACHED and stop the branch that got here.

        The branch the victim was on is marked BLOCKED_EXTERNAL rather than
        failed: everything it collected before the departure stays in the graph
        (§P22 / §P25), and the scheduler is free to pick up any other target-app
        branch that still has unexplored actions.
        """
        previous = self._lookup_state(self._current_state_id)
        # The last target-app screen, not the boundary screen - "which screen of
        # the sample sent the victim here" is the question an analyst asks.
        previous_target = (
            previous.state_id
            if previous is not None and previous.ownership == "TARGET_APP"
            else self._root_state_id
        )
        reason = self._boundary_reason(semantic_type, ownership, activity, visible)
        event = {
            "type": "EXTERNAL_BOUNDARY_REACHED",
            "timestamp": elapsed_ts,
            "target_package": self.package_name,
            "foreground_package": foreground_package,
            "activity": activity,
            "screen_type": semantic_type,
            "ownership": ownership,
            "previous_target_state": previous_target,
            "last_action": (
                getattr(previous, "entry_action", "") if previous else ""
            ),
            "depth": getattr(previous, "depth", 0) if previous else 0,
            "reason": reason,
            "screenshot_ref": screenshot_ref,
            "external_state_id": external_state_id,
            "branch_status": BranchStatus.BLOCKED_EXTERNAL.value,
        }
        self.boundary_events.append(event)

        blocked = self._lookup_state(previous_target)
        if blocked is not None and not blocked.branch_status:
            blocked.branch_status = BranchStatus.BLOCKED_EXTERNAL.value
            self.branches_blocked += 1

        logger.info(
            "[DAE][BOUNDARY] target=%s foreground=%s activity=%s reason=%s",
            self.package_name, foreground_package, activity, reason,
        )
        logger.info("[DAE][BOUNDARY] action=STOP_BRANCH from=%s", previous_target)
        logger.info(
            "[DAE][BRANCH] status=%s", BranchStatus.BLOCKED_EXTERNAL.value,
        )
        return event

    def _return_to_target_action(self) -> Dict[str, Any]:
        """
        Deterministic route home from a system boundary.

        `press_back` is not used: a boundary reached via an intent may have no
        back edge to the sample, and pressing back repeatedly is how a run ends
        up on the launcher. Re-launching the sample's component is unambiguous
        and puts the agent exactly where the analysis needs it.
        """
        self.boundary_returns += 1
        pkg = self._boundary_package or "system"
        logger.info(
            "[ExplorationGraph] BOUNDARY_RETURN_TO_TARGET from=%s to=%s "
            "(actions_spent=%d/%d)",
            pkg, self.package_name, self._boundary_actions.get(pkg, 0),
            ExplorationBudget.MAX_BOUNDARY_ACTIONS,
        )
        return {
            "tool": "start_activity",
            "package": self.package_name,
            "goal": "RETURN_TO_TARGET",
            "reasoning": (
                f"Boundary '{pkg}' exhausted its "
                f"{ExplorationBudget.MAX_BOUNDARY_ACTIONS}-action allowance; "
                f"returning to {self.package_name}"
            ),
            "confidence": 0.95,
            "_source": "exploration_engine",
            "_selected_by": "boundary_return",
            "_state_id": self._current_state_id or "",
        }

    def _build_action_inventory(
        self,
        ui_nodes: List[Any],
        screen_type: str = "",
        field_overrides: Optional[Dict[str, Any]] = None,
    ) -> List[ActionItem]:
        """Enumerate all actionable elements from UI nodes."""
        from sudarshan_core.engines.agentic.device_properties import (
            FALLBACK_SCREEN_HEIGHT,
            FALLBACK_SCREEN_WIDTH,
        )
        from sudarshan_core.engines.agentic.semantic_action import SemanticRole, classify_semantic_role

        items: List[ActionItem] = []
        scroll_containers: List[str] = []
        context_text = _visible_text_summary(ui_nodes)
        default_x = FALLBACK_SCREEN_WIDTH // 2
        default_y = int(FALLBACK_SCREEN_HEIGHT * 0.5)
        # Position of each input among the inputs on this screen. The first
        # unlabelled field on a login form is the identifier; see
        # credentials.resolve_field_kind.
        input_index = 0
        from sudarshan_core.engines.agentic.credentials import all_secret_values

        issued_values = all_secret_values()

        for idx, n in enumerate(ui_nodes):
            node_id = getattr(n, "node_id", f"n{idx}")
            text = getattr(n, "text", "") or ""
            desc = getattr(n, "desc", "") or ""
            is_input = _is_input_node(n)
            field_kind = ""
            field_classification = None
            field_constraints = None
            if is_input:
                from sudarshan_core.engines.agentic.credentials import (
                    resolve_field_classification,
                )
                from sudarshan_core.engines.agentic.field_constraints import (
                    extract_constraints,
                )
                # The full classification, not just the legacy string: the
                # value typed has to fit the field, and "password" cannot tell
                # a 4-digit MPIN from a 12-character login password.
                # An answer already resolved for this node wins. The caller is
                # async and can consult the model for fields the local patterns
                # could not name; this build is synchronous and cannot, which
                # is why the resolution arrives as data rather than being done
                # here. Nothing is resolved for the ordinary captioned field,
                # so the deterministic path below stays the normal one.
                field_classification = (field_overrides or {}).get(
                    getattr(n, "node_id", "")
                )
                if field_classification is None:
                    field_classification = resolve_field_classification(
                        field_label=getattr(n, "field_label", "") or "",
                        resource_id=getattr(n, "resource_id", "") or "",
                        content_desc=desc,
                        class_name=getattr(n, "class_name", "") or "",
                        text=text,
                        hint=getattr(n, "hint", "") or "",
                        input_type=getattr(n, "input_type", "") or "",
                        is_password=bool(getattr(n, "is_password", False)),
                        index=input_index,
                        screen_type=screen_type,
                    )
                field_kind = field_classification.legacy_kind
                field_constraints = extract_constraints(
                    field_type=field_classification.field_type,
                    field_label=getattr(n, "field_label", "") or "",
                    hint=getattr(n, "hint", "") or "",
                    resource_id=getattr(n, "resource_id", "") or "",
                    content_desc=desc,
                    class_name=getattr(n, "class_name", "") or "",
                    text=text,
                    is_password=bool(getattr(n, "is_password", False)),
                    max_length=getattr(n, "max_length", None),
                    input_type=getattr(n, "input_type", "") or "",
                )
                input_index += 1
                # §P34: what the field was judged to be, how sure, and on what
                # evidence. Deliberately does NOT log the value that will go
                # into it - §P28 asks the record to carry the field TYPE and the
                # value SOURCE rather than the value itself, and this line is
                # the field half of that pair (the value half is emitted by the
                # input verifier as [DAE][INPUT]).
                logger.info(
                    "[DAE][FIELD] type=%s confidence=%.2f source=%s legacy=%s "
                    "numeric=%s length=%s",
                    field_classification.field_type.value,
                    float(getattr(field_classification, "confidence", 0.0) or 0.0),
                    getattr(field_classification, "source", "") or "unknown",
                    field_kind,
                    field_constraints.numeric_only,
                    field_constraints.exact_length
                    or field_constraints.max_length
                    or "-",
                )
                # An input's label must name the FIELD, never its contents.
                # Deriving it from `text` meant the label changed the moment the
                # agent typed, which changed ActionItem.signature(), which made
                # the merge path in observe() append a fresh unexplored copy of
                # the same field on every revisit - 306 action ids for six
                # widgets on one live LoginActivity run. Contents are still
                # available on the node for evidence; they are not identity.
                # Caption first: on the WebView banking apps the field has no
                # id and no desc, and "Username" / "Login Password" is the only
                # human-readable name it has.
                label = (
                    getattr(n, "field_label", "")
                    or desc
                    or getattr(n, "resource_id", "")
                    or (f"{field_kind} field" if field_kind else "")
                    or node_id
                )
            else:
                label = text or desc or getattr(n, "resource_id", "") or node_id
            is_scrollable = getattr(n, "is_scrollable", False)
            is_clickable = getattr(n, "is_clickable", True)
            is_checkable = getattr(n, "is_checkable", False)
            cx = getattr(n, "center_x", 0) or default_x
            cy = getattr(n, "center_y", 0) or default_y
            bounds = getattr(n, "bounds", "")
            existing_role = getattr(n, "semantic_role", SemanticRole.UNKNOWN.value)
            detection_source = getattr(n, "detection_source", "uiautomator")
            classification = classify_semantic_role(
                label=label,
                class_name=getattr(n, "class_name", ""),
                context_text=context_text,
                is_checkable=is_checkable,
                is_clickable=is_clickable,
                is_input=is_input,
                is_scrollable=is_scrollable,
                checked=getattr(n, "checked", None),
                bounds_area=_bounds_area(bounds),
            )
            semantic_role = classification.role.value
            if existing_role and existing_role != SemanticRole.UNKNOWN.value:
                if classification.confidence < 0.6:
                    semantic_role = existing_role
            confidence = float(
                getattr(n, "confidence", 0) or classification.confidence or 0.99
            )

            if is_scrollable:
                scroll_containers.append(node_id)
                items.append(ActionItem(
                    action_id=self._next_action_id(),
                    node_id=node_id,
                    action_type="scroll",
                    label=f"scroll:{label}",
                    resource_id=getattr(n, "resource_id", ""),
                    class_name=getattr(n, "class_name", ""),
                    center_x=cx,
                    center_y=cy,
                    is_scrollable=True,
                    scroll_container_id=node_id,
                    scroll_direction="down",
                    semantic_role=SemanticRole.EXPAND.value,
                    detection_source=detection_source,
                    confidence=confidence,
                    bounds=bounds,
                ))

            if is_input:
                items.append(ActionItem(
                    action_id=self._next_action_id(),
                    node_id=node_id,
                    action_type="input",
                    label=label,
                    resource_id=getattr(n, "resource_id", ""),
                    class_name=getattr(n, "class_name", ""),
                    center_x=cx,
                    center_y=cy,
                    is_input=True,
                    field_kind=field_kind,
                    field_type=(
                        field_classification.field_type.value
                        if field_classification else "UNKNOWN"
                    ),
                    field_confidence=(
                        field_classification.confidence if field_classification else 0.0
                    ),
                    field_evidence=(
                        list(field_classification.evidence)
                        if field_classification else []
                    ),
                    field_source=(
                        field_classification.source if field_classification else ""
                    ),
                    field_min_length=(
                        field_constraints.min_length if field_constraints else None
                    ),
                    field_max_length=(
                        field_constraints.max_length if field_constraints else None
                    ),
                    field_numeric_only=(
                        field_constraints.numeric_only if field_constraints else False
                    ),
                    semantic_role=SemanticRole.INPUT.value,
                    detection_source=detection_source,
                    confidence=confidence,
                    bounds=bounds,
                    # Scrolling a long form makes a new screen that repeats some
                    # of its fields. One already holding a value this run typed
                    # is done; refilling it cost more than the fields still left.
                    explored=bool(text) and text in issued_values,
                ))
            elif is_checkable:
                items.append(ActionItem(
                    action_id=self._next_action_id(),
                    node_id=node_id,
                    action_type="check",
                    label=label,
                    resource_id=getattr(n, "resource_id", ""),
                    class_name=getattr(n, "class_name", ""),
                    center_x=cx,
                    center_y=cy,
                    is_checkable=True,
                    checked=getattr(n, "checked", None),
                    is_clickable=is_clickable,
                    semantic_role=semantic_role,
                    detection_source=detection_source,
                    confidence=confidence,
                    bounds=bounds,
                ))
            elif (is_clickable or is_checkable) and not _is_decorative_label(
                label, getattr(n, "resource_id", "") or "", detection_source,
            ):
                action_type = "click"
                label_lower = label.lower()
                if _text_matches(label_lower, _MENU_KEYWORDS):
                    action_type = "menu"
                elif "tab" in getattr(n, "class_name", "").lower():
                    action_type = "tab"

                items.append(ActionItem(
                    action_id=self._next_action_id(),
                    node_id=node_id,
                    action_type=action_type,
                    label=label,
                    resource_id=getattr(n, "resource_id", ""),
                    class_name=getattr(n, "class_name", ""),
                    center_x=cx,
                    center_y=cy,
                    is_clickable=is_clickable,
                    semantic_role=semantic_role,
                    detection_source=detection_source,
                    confidence=confidence,
                    bounds=bounds,
                ))

        return _prune_container_actions(items)

    def _log_action_discovered(self, state: ExplorationState, item: ActionItem) -> None:
        from sudarshan_core.engines.agentic.action_dispatch import pipeline_log
        pipeline_log(
            "ACTION_DISCOVERED",
            action_id=item.action_id,
            state_id=state.state_id,
            semantic_role=item.semantic_role,
            source=item.detection_source,
            text=item.label[:80],
            clickable=item.is_clickable,
            bounds=item.bounds,
        )

    def observe(
        self,
        obs: Any,
        semantic_type: str = "UNKNOWN",
        foreground_package: str = "",
        parent_state_id: str = "",
        entry_action: str = "",
        elapsed_ts: str = "00:00",
        ownership: str = "",
        field_overrides: Optional[Dict[str, Any]] = None,
    ) -> ExplorationState:
        """
        Incorporate an observation into the graph. Returns the state node.

        `field_overrides` maps a UINode's `node_id` to an already-resolved
        FieldClassification, for inputs whose type the caller worked out by
        means this synchronous path cannot use - currently the model
        escalation for unlabelled WebView forms. Omitting it leaves the
        deterministic classification in charge, which is the normal case.
        """
        from sudarshan_core.engines.agentic.screen_classifier import (
            ScreenType,
            is_explorable_screen_type,
        )

        ui_nodes = getattr(obs, "ui_nodes", [])
        activity = getattr(obs, "activity", "unknown")
        visible = _visible_text_summary(ui_nodes)
        fg = foreground_package or self.package_name

        # Resolve ownership if not provided
        if not ownership:
            from sudarshan_core.engines.agentic.screenshot_policy import (
                resolve_screen_ownership,
            )
            ow = resolve_screen_ownership(
                fg, self.package_name, activity, semantic_type,
                companion_packages=self.companion_packages,
            )
            ownership = ow.value

        # A companion is the sample's own surface whatever the CALLER resolved.
        # Normalised here rather than trusted from the caller because adoption
        # can happen after that caller classified the same observation: on the
        # iteration a hand-off is first seen, the screen was classified
        # EXTERNAL_APP microseconds before the package became a companion, and
        # leaving it that way would file the payload's first screen - usually
        # its most interesting one - outside the target graph.
        if fg in self.companion_packages and ownership in _SYSTEM_OWNERSHIP:
            logger.info(
                "[DAE][TARGET] companion=%s ownership=%s -> TARGET_APP",
                fg, ownership,
            )
            ownership = "TARGET_APP"

        # HOME_LAUNCHER: record transition, do NOT add to target graph
        if ownership == "HOME_LAUNCHER" or semantic_type == ScreenType.HOME_LAUNCHER:
            self._home_observation_count += 1
            self._record_transition_event(
                "TARGET_APP_EXITED_TO_HOME",
                fg, activity, elapsed_ts, ownership,
            )
            # Return a lightweight placeholder - not a real exploration state
            return self._placeholder_state(
                semantic_type=ScreenType.HOME_LAUNCHER,
                ownership=ownership,
                activity=activity,
                foreground_package=fg,
            )

        # CRASH_STATE: record crash event, do NOT explore as target branch
        if ownership in ("CRASH_STATE", "APP_NOT_RESPONDING") or semantic_type in (
            ScreenType.CRASH_STATE, ScreenType.APP_NOT_RESPONDING,
        ):
            self._record_crash_event(activity, fg, elapsed_ts, ownership)
            return self._placeholder_state(
                semantic_type=semantic_type,
                ownership=ownership,
                activity=activity,
                foreground_package=fg,
            )

        # EXTERNAL_APP / SYSTEM boundary: keep installer/VPN/permission
        # dialogs in the explorable graph (they have OK/Install/Allow).
        # Unrelated third-party apps stay in the external graph.
        if (
            ownership in _SYSTEM_OWNERSHIP
            and fg != self.package_name
            and fg not in self.companion_packages
        ):
            interactive = (
                ownership in _INTERACTIVE_BOUNDARY_OWNERSHIP
                or semantic_type in _INTERACTIVE_BOUNDARY_TYPES
            )
            # Safety-net: screen_classifier may not have had enough UI text to
            # produce an interactive semantic_type (e.g. spinner still loading).
            # Use the confidence-based boundary role detector as a last resort.
            #
            # NOT applied to SYSTEM_SETTINGS. is_safe_interactive_boundary()
            # answers True for com.android.settings on package name alone, so
            # running it here would re-admit the whole Settings application
            # through the back door and undo the frozenset change above. A
            # Settings screen must earn admission via semantic_type, which is
            # how the accessibility and VPN consent flows still get in.
            if not interactive and ownership != "SYSTEM_SETTINGS":
                from sudarshan_core.engines.agentic.screenshot_policy import (
                    is_safe_interactive_boundary,
                )
                interactive = is_safe_interactive_boundary(fg, activity)

            # A boundary the agent is allowed into is still a boundary: it gets
            # a bounded allowance, not the run. Past it the screen is demoted to
            # the external graph and a return to the target is demanded.
            if interactive and self._boundary_budget_exhausted(fg):
                logger.info(
                    "[ExplorationGraph] BOUNDARY_LIMIT_REACHED package=%s "
                    "actions=%d/%d - demoting to external and returning to %s",
                    fg, self._boundary_actions.get(fg, 0),
                    ExplorationBudget.MAX_BOUNDARY_ACTIONS, self.package_name,
                )
                self._record_transition_event(
                    "BOUNDARY_LIMIT_REACHED", fg, activity, elapsed_ts, ownership,
                )
                self._boundary_return_required = True
                interactive = False

            logger.info(
                "[ExplorationGraph] BOUNDARY_TRANSITION "
                "from_package=%s to_package=%s ownership=%s "
                "semantic_type=%s interactive=%s",
                self.package_name, fg, ownership, semantic_type, interactive,
            )
            if not interactive:
                return self._observe_external(
                    obs, semantic_type, fg, activity, visible, ui_nodes,
                    ownership, parent_state_id, entry_action, elapsed_ts,
                )

            if self._boundary_package != fg:
                self._boundary_package = fg
                logger.info(
                    "[ExplorationGraph] BOUNDARY_ENTER package=%s ownership=%s "
                    "semantic_type=%s budget=%d",
                    fg, ownership, semantic_type,
                    ExplorationBudget.MAX_BOUNDARY_ACTIONS,
                )
        elif (
            fg == self.package_name or fg in self.companion_packages
        ) and self._boundary_package:
            # Back on the sample: the excursion is over.
            logger.info(
                "[ExplorationGraph] BOUNDARY_RETURN_TO_TARGET package=%s "
                "after %d action(s)",
                self._boundary_package,
                self._boundary_actions.get(self._boundary_package, 0),
            )
            self._boundary_package = ""
            self._boundary_return_required = False

        screen_hash, ui_tree_hash = compute_composite_state_signature(
            activity, fg, ui_nodes,
            webview_sig="webview" if getattr(obs, "is_webview", False) else "",
        )

        # Deduplicate: find existing state with same signature
        existing_id = None
        for sid, state in self.states.items():
            if state.screen_hash == screen_hash and state.ui_tree_hash == ui_tree_hash:
                existing_id = sid
                break

        if existing_id:
            state = self.states[existing_id]
            state.visit_count += 1
            self._current_state_id = existing_id
            self._visit_history.append(existing_id)
            # Returning to a known screen puts the walk back at that screen's
            # depth, so anything discovered from here is numbered relative to
            # where it was actually reached from rather than to the deepest
            # point the run has ever seen.
            self._current_depth = state.depth
            self._detect_loop(existing_id, elapsed_ts)
            # Merge new actions not yet in inventory
            existing_by_sig = {
                a.signature(): a for a in state.actionable_elements
            }
            for item in self._build_action_inventory(
                ui_nodes, semantic_type, field_overrides,
            ):
                known = existing_by_sig.get(item.signature())
                if known is None:
                    state.actionable_elements.append(item)
                    existing_by_sig[item.signature()] = item
                    self._log_action_discovered(state, item)
                    continue

                # Same control, possibly somewhere else on screen. Refresh
                # WHERE it is, and nothing else.
                #
                # Focusing a field raises the soft keyboard, and a form long
                # enough to be covered by it scrolls. Measured on Google
                # Contacts' editor - name, phone and email in one form -
                # tapping the bottom field moved every field up by 91px while
                # their SIZES were unchanged. `signature()` buckets on size
                # only, deliberately, so that a scroll does not fork the state;
                # but that also meant the moved control matched an existing
                # entry whose coordinates were never updated, and the walk went
                # on tapping a point 91px stale against a field 168px tall.
                #
                # Exploration progress is untouched on purpose: clearing
                # `explored` here would re-offer fields the form had already
                # accepted, which is the loop this is meant to remove.
                if (item.center_x, item.center_y) != (known.center_x, known.center_y):
                    logger.debug(
                        "[ExplorationGraph] Refreshed geometry for '%s': "
                        "(%d,%d) -> (%d,%d)",
                        known.label, known.center_x, known.center_y,
                        item.center_x, item.center_y,
                    )
                known.center_x = item.center_x
                known.center_y = item.center_y
                known.bounds = item.bounds
                known.checked = item.checked
            return state

        state_id = self._next_state_id()
        actions = self._build_action_inventory(
            ui_nodes, semantic_type, field_overrides,
        )
        scrollable = [a.node_id for a in actions if a.is_scrollable]

        # Enforce exploration state budget
        real_states = [
            s for s in self.states.values()
            if not s.state_id.startswith("PLACEHOLDER-")
        ]
        if len(real_states) >= ExplorationBudget.MAX_STATES:
            self.stop_reason = StopReason.SAFETY_BOUNDARY_REACHED
            logger.warning(
                "[ExplorationGraph] MAX_STATES (%d) reached",
                ExplorationBudget.MAX_STATES,
            )
            return self._placeholder_state(
                semantic_type=semantic_type,
                ownership=ownership or "TARGET_APP",
                activity=activity,
                foreground_package=fg,
            )

        # ── Target-app depth (§P16) ──────────────────────────────────────────
        # A newly discovered screen of the SAMPLE sits one deeper than the
        # screen it was reached from. A boundary screen admitted into this
        # graph - a permission dialog, an installer sheet - does NOT: answering
        # a prompt is a prerequisite the victim has to clear, not progress into
        # the application, and counting it would let a sample inflate the run's
        # headline metric just by asking for permissions.
        resolved_ownership = ownership or "TARGET_APP"
        is_target_screen = resolved_ownership == "TARGET_APP"
        if not self.states:
            depth = 0                      # the screen the launcher opened
        elif is_target_screen:
            depth = self._current_depth + 1
        else:
            depth = self._current_depth

        state = ExplorationState(
            state_id=state_id,
            screen_hash=screen_hash,
            ui_tree_hash=ui_tree_hash,
            activity_name=activity,
            package_name=self.package_name,
            foreground_package=fg,
            visible_text_summary=visible,
            semantic_type=semantic_type,
            ownership=resolved_ownership,
            actionable_elements=actions,
            scrollable_regions=scrollable,
            timestamp=elapsed_ts,
            parent_state_id=parent_state_id or self._current_state_id,
            entry_action=entry_action,
            is_webview=bool(getattr(obs, "is_webview", False)),
            depth=depth,
        )
        if is_target_screen and depth > self._current_depth:
            logger.info(
                "[DAE][DEPTH] previous=%d current=%d new_target_state=true "
                "state=%s activity=%s",
                self._current_depth, depth, state_id, activity,
            )
        self._current_depth = depth
        self.states[state_id] = state
        # First target-app screen recorded is the task root (see _at_target_root).
        if not self._root_state_id and is_target_screen:
            self._root_state_id = state_id
        self._current_state_id = state_id
        self._visit_history.append(state_id)
        if parent_state_id:
            self._backtrack_stack.append(parent_state_id)
        from sudarshan_core.engines.agentic.action_dispatch import pipeline_log
        pipeline_log(
            "STATE_DETECTED",
            state_id=state_id,
            semantic_type=semantic_type,
            ownership=ownership or "TARGET_APP",
            foreground_package=fg,
            actions=len(actions),
        )
        for item in actions:
            self._log_action_discovered(state, item)

        # Update application profile from observation
        self._update_profile(state, semantic_type, visible)

        # Detect evidence moments
        moments = self._detector.detect(obs, semantic_type, state_id, elapsed_ts)
        for m in moments:
            self.evidence_moments.append(m)
            self._journey.add_moment(m)

        if semantic_type == "SYSTEM_PERMISSION":
            self.permissions_observed += 1
        if semantic_type in ("UPDATE_PROMPT", "EXTERNAL_APK", "VPN_REQUEST"):
            self.dialogs_explored += 1
        if getattr(obs, "is_webview", False):
            self.webviews_explored += 1

        return state

    def _update_profile(
        self, state: ExplorationState, semantic_type: str, visible: str
    ) -> None:
        if state.activity_name not in self.profile.discovered_activities:
            self.profile.discovered_activities.append(state.activity_name)
        if semantic_type not in self.profile.discovered_ui_states:
            self.profile.discovered_ui_states.append(semantic_type)

        if _text_matches(visible, _UPDATE_KEYWORDS):
            self.profile.add_workflow("update_flow")
            self.profile.add_suspicious("presents update prompt")
            self.profile.revise_purpose(
                "Application presenting update/download workflow",
                "update keywords observed",
            )
        if _text_matches(visible, _VPN_KEYWORDS):
            self.profile.add_workflow("vpn_flow")
            self.profile.add_suspicious("requests VPN configuration")
        if _text_matches(visible, _APK_KEYWORDS):
            self.profile.add_workflow("external_apk_flow")
            self.profile.add_suspicious("requests external application install")
        if semantic_type == "ACCESSIBILITY_DIALOG":
            self.profile.add_security_capability("accessibility")
            self.profile.add_suspicious("requests accessibility service")
        if semantic_type == "SYSTEM_PERMISSION":
            self.profile.add_feature("runtime_permissions")
        if semantic_type == "SETTINGS":
            self.profile.add_feature("settings_screen")
        if semantic_type == "BANK_LOGIN":
            self.profile.revise_purpose(
                "Application with authentication/login flow",
                "login screen detected",
            )
        if semantic_type == "HOME":
            self.profile.add_feature("home_screen")

        unexplored = state.unexplored_actions()
        self.profile.unexplored_capabilities = [
            a.label for a in unexplored[:20]
        ]

    def record_action(
        self,
        source_state_id: str,
        target_state_id: str,
        action_type: str,
        target_description: str,
        success: bool = True,
        screenshot_id: str = "",
        action_id: str = "",
        verified: Optional[bool] = None,
        dispatched: bool = True,
        executed: bool = False,
        max_attempts: int = 3,
        attempts: int = 0,
        pre_state_hash: str = "",
        post_state_hash: str = "",
        ui_changed: Optional[bool] = None,
        ever_ui_changed: Optional[bool] = None,
        new_actions_found: int = 0,
        runtime_events: int = 0,
        failure_reason: str = "",
        input_verified: Optional[bool] = None,
    ) -> ExplorationEdge:
        """Record an action edge between states.

        An action is only resolved (removed from the unexplored set) when it is
        verified, failed after bounded attempts, blocked, or unreachable.
        `verified` defaults to `success` for older callers.

        `ever_ui_changed` tracks whether the UI changed at ANY point across all
        retry attempts for this action.  This prevents a successful action from
        being marked `failed` just because the FINAL retry happened to catch the
        screen mid-transition and produced the same hash as the pre-action state.
        When `ever_ui_changed` is not supplied by the caller it falls back to the
        current-attempt `ui_changed` value (backward-compatible).
        """
        if verified is None:
            verified = bool(success)
        if success and action_type in ("input", "type_text") and input_verified is not False:
            # Same reasoning as the input branch below, applied to the EDGE:
            # text entry does not move the screen hash by design, so a verifier
            # that looks for a screen change can only ever report "unchanged".
            # Without this every accepted keystroke is drawn as a failed edge in
            # the exploration graph the analyst reads.
            #
            # `input_verified is False` means the population verifier READ the
            # field afterwards and found our value absent. That is a positive
            # observation, not the absence of one, and it outranks the "typing
            # never changes the hash" allowance: drawing it as a successful
            # edge would put a field we know is empty in the analyst's graph.
            verified = True
        # If the caller tracked UI change across all attempts, prefer that over
        # the single-attempt snapshot.  An action that moved the UI on attempt 1
        # must not be marked failed because attempt 3 caught the same hash again.
        any_ui_change = bool(
            ever_ui_changed if ever_ui_changed is not None
            else (ui_changed if ui_changed is not None else False)
        )
        self.actions_attempted += 1
        if success and verified:
            self.actions_successful += 1
        elif not success or not verified:
            self.actions_failed += 1

        status = "success" if (success and verified) else "failed"
        changed = bool(ui_changed) if ui_changed is not None else bool(
            source_state_id != (target_state_id or source_state_id)
        )
        edge = ExplorationEdge(
            edge_id=self._next_edge_id(),
            source_state_id=source_state_id,
            target_state_id=target_state_id or source_state_id,
            action_type=action_type,
            target_description=target_description,
            result=status,
            verified=bool(success and verified),
            timestamp=str(int(time.time())),
            screenshot_ids=[screenshot_id] if screenshot_id else [],
            action_id=action_id,
            pre_state_hash=pre_state_hash,
            post_state_hash=post_state_hash,
            ui_changed=changed,
            new_actions_found=new_actions_found,
            runtime_event_count=runtime_events,
            retry_count=attempts,
            failure_reason=failure_reason if status != "success" else "",
            status=status,
        )
        self.edges.append(edge)
        self.action_results.append({
            "action_id": action_id or edge.edge_id,
            "source_state": source_state_id,
            "target_state": target_state_id or source_state_id,
            "action_type": action_type,
            "label": target_description,
            "pre_state_hash": pre_state_hash,
            "post_state_hash": post_state_hash,
            "ui_changed": changed,
            "ever_ui_changed": any_ui_change,
            "new_actions_found": new_actions_found,
            "runtime_events": runtime_events,
            "status": status,
            "failure_reason": failure_reason if status != "success" else "",
            "retry_count": attempts,
        })

        # Resolve against the state that actually OWNS the action.
        #
        # Two ways this used to strand an action permanently unresolved:
        #   - `source_state_id in self.states` skipped external/boundary states
        #     entirely, so nothing taken on an installer or permission screen
        #     was ever marked, and the same button was re-selected forever.
        #   - when the caller's `source_state_id` did not hold `action_id` (the
        #     screen was re-identified between selection and recording), the
        #     loop matched nothing and returned silently.
        #
        # The owning state is located by action_id when one is supplied. Only
        # that state's inventory is touched, so a transition's DESTINATION state
        # keeps its own actions unexplored and stays independently explorable.
        state = self._lookup_state(source_state_id)
        if action_id and (
            state is None
            or not any(a.action_id == action_id for a in state.actionable_elements)
        ):
            owner = self._state_owning_action(action_id)
            if owner is not None:
                if state is not None:
                    logger.debug(
                        "[ExplorationGraph] Action '%s' recorded against %s but "
                        "owned by %s - resolving on the owner",
                        action_id, source_state_id, owner.state_id,
                    )
                state = owner

        if state is not None:
            for a in state.actionable_elements:
                matched = False
                if action_id and a.action_id == action_id:
                    matched = True
                elif action_id:
                    matched = False
                elif a.label == target_description:
                    matched = True
                elif a.node_id and a.node_id in target_description:
                    matched = True
                if matched:
                    if dispatched:
                        a.dispatched = True
                    a.selected = True
                    if attempts:
                        a.execution_attempts = attempts
                    else:
                        a.execution_attempts += 1
                    if success and verified:
                        # ADB succeeded AND the UI hash changed → fully explored.
                        a.explored = True
                        a.verified = True
                        a.executed = True
                        logger.debug(
                            "[ExplorationGraph] Action '%s' EXPLORED (verified, ui_changed)",
                            target_description,
                        )
                    elif success and any_ui_change:
                        # ADB succeeded and the UI changed at some point across
                        # retries, but the final hash happened to match.  The
                        # action WAS effective — do NOT mark it failed.  Mark as
                        # explored so the graph advances past it.
                        a.explored = True
                        a.executed = True
                        logger.debug(
                            "[ExplorationGraph] Action '%s' EXPLORED "
                            "(ever_ui_changed=True, adb_success=True)",
                            target_description,
                        )
                    elif (
                        success
                        and action_type in ("input", "type_text")
                        and input_verified is False
                    ):
                        # The field was READ after typing and our value was not
                        # in it. adb exiting 0 only means the keystrokes were
                        # delivered somewhere - to a field that had scrolled
                        # away, to one that rejected them, or nowhere at all.
                        #
                        # Resolving this as explored is what let a walk press
                        # Submit on a form it had not filled: the field left
                        # `pending_inputs`, which released the held submit
                        # control, and the app's validation error was then read
                        # as the app rejecting our data rather than as our own
                        # failure to enter it. So it stays unresolved and is
                        # offered again - bounded, because a field that refuses
                        # input twice will not take it on the third try.
                        a.executed = True
                        a.fill_attempts += 1
                        if a.fill_attempts >= ExplorationBudget.MAX_INPUT_FILL_ATTEMPTS:
                            a.failed = True
                            logger.info(
                                "[ExplorationGraph] Input '%s' FAILED - value "
                                "did not land after %d fill attempt(s)",
                                target_description, a.fill_attempts,
                            )
                        else:
                            logger.info(
                                "[ExplorationGraph] Input '%s' NOT POPULATED "
                                "(attempt %d/%d) - left unresolved for retry",
                                target_description, a.fill_attempts,
                                ExplorationBudget.MAX_INPUT_FILL_ATTEMPTS,
                            )
                    elif success and action_type in ("input", "type_text"):
                        # Text entry is deliberately NOT a state change: a
                        # field's value is no longer part of screen identity, so
                        # an accepted keystroke leaves the hash where it was.
                        # Judging it by ui_changed would report every successful
                        # type_text as failed, which is both wrong in the report
                        # and wrong for the walk - the field would be retried
                        # instead of the form being completed.
                        #
                        # Reached when the population verifier confirmed the
                        # value landed, or could not tell - an INCONCLUSIVE
                        # read (a masked field exposing neither text nor
                        # length) must resolve exactly as it did before, or
                        # every password box on such a device would loop.
                        a.explored = True
                        a.executed = True
                        a.verified = True
                        logger.debug(
                            "[ExplorationGraph] Input '%s' EXPLORED "
                            "(text entry does not change screen identity)",
                            target_description,
                        )
                    else:
                        # ADB may or may not have succeeded; the UI never changed
                        # across any of the attempts.
                        if executed:
                            a.executed = True
                        if a.execution_attempts >= max_attempts and not any_ui_change:
                            # Only give up after we have truly exhausted retries
                            # AND the UI never moved.  A timing race that clears
                            # on the next observe must not prematurely block the
                            # branch.
                            a.failed = True
                            logger.debug(
                                "[ExplorationGraph] Action '%s' FAILED "
                                "(attempts=%d, ever_ui_changed=False)",
                                target_description, a.execution_attempts,
                            )
                    break
            # Keyed on the OWNING state, so scroll depth and the fully-explored
            # flag describe the screen the action actually belongs to.
            owner_id = state.state_id
            if action_type == "scroll":
                self._scroll_depth[owner_id] = (
                    self._scroll_depth.get(owner_id, 0) + 1
                )
            # ── Form completion (§P26) ───────────────────────────────────────
            # A form counts as COMPLETED when its commit control was pressed
            # and every input on the screen had already been filled. Both
            # halves matter: pressing Submit on an empty form is not a
            # completed form, and filling every box without ever committing is
            # not one either. Counted once per screen.
            if (
                success
                and owner_id not in self._forms_completed
                and any(a.action_type == "input" for a in state.actionable_elements)
                and _form_is_filled(state)
            ):
                committed = next(
                    (a for a in state.actionable_elements
                     if a.action_id == action_id or a.label == target_description),
                    None,
                )
                # A commit is either a recognised submit VERB ("Login",
                # "Continue", "Verify") or, on a form whose every box is
                # already filled, a click on an affirmative control. The verb
                # list alone under-counted: a real e-challan form commits with
                # "Get Details", which is not a submit word in any language
                # list but carries semantic_role=ACCEPT and is unambiguously
                # the button that submits the form. The `_form_is_filled`
                # guard above is what makes the second rule safe - an
                # affirmative click on a HALF-filled form is not a completion.
                _committed_by_role = (
                    committed is not None
                    and committed.action_type == "click"
                    and getattr(committed, "semantic_role", "") in (
                        "ACCEPT", "SUBMIT", "PROGRESS",
                    )
                )
                if committed is not None and (
                    _is_form_commit_action(committed) or _committed_by_role
                ):
                    self._forms_completed.add(owner_id)
                    logger.info(
                        "[DAE][FORM] state=%s status=COMPLETED commit='%s' "
                        "fields=%d",
                        owner_id, committed.label,
                        sum(1 for a in state.actionable_elements
                            if a.action_type == "input"),
                    )

            if not state.unexplored_actions():
                state.explored = True
                # Read defensively, as elsewhere in this class: the graph
                # legitimately holds states built by fixtures and by other
                # subsystems, which need not carry every field. Book-keeping
                # must never be able to abort a run.
                if not getattr(state, "branch_status", ""):
                    try:
                        state.branch_status = BranchStatus.COMPLETED.value
                    except AttributeError:
                        pass
                logger.debug(
                    "[ExplorationGraph] State '%s' fully explored", owner_id,
                )

        if action_type == "scroll":
            self.scroll_regions_explored += 1
        elif action_type == "menu":
            self.menus_explored += 1
        elif action_type == "tab":
            self.tabs_explored += 1

        # Charge system-boundary excursions against their allowance.
        self._note_boundary_action(source_state_id)

        return edge

    def _lookup_state(self, state_id: str) -> Optional[ExplorationState]:
        if state_id in self.states:
            return self.states[state_id]
        if state_id in self.external_states:
            return self.external_states[state_id]
        return None

    def _state_owning_action(self, action_id: str) -> Optional[ExplorationState]:
        """The state whose inventory contains `action_id`, if any."""
        if not action_id:
            return None
        for pool in (self.states, self.external_states):
            for state in pool.values():
                for a in state.actionable_elements:
                    if a.action_id == action_id:
                        return state
        return None

    def _pending_state_id(self) -> Optional[str]:
        """
        The next state worth travelling to: the DEEPEST one with work left.

        Insertion order used to decide this, which returned the shallowest
        pending state and quietly made the whole walk breadth-first. The effect
        compounds: every time a branch dead-ended the scheduler sent the agent
        back to the launch screen, so the run kept re-exploring the top of the
        app and the deep screens - which is where a fraud journey actually is -
        were reached late or never. §P13 asks for depth-first, and this is the
        one place the ordering was decided.

        Ties are broken by discovery order, newest first, so the branch the
        walk was most recently on is resumed rather than an equally deep one it
        left long ago.
        """
        candidates = [
            state for sid, state in self.states.items()
            if not sid.startswith("PLACEHOLDER-")
            and (state.ownership or "TARGET_APP") == "TARGET_APP"
            and state.unexplored_actions()
        ]
        if candidates:
            deepest = max(
                candidates,
                key=lambda s: (s.depth, self._discovery_order(s.state_id)),
            )
            return deepest.state_id
        # Boundary screens admitted to the target graph - a permission dialog,
        # an installer sheet. Ranked below every target screen on purpose:
        # answering a prompt is a prerequisite, not a way further into the app.
        for sid, state in self.states.items():
            if sid.startswith("PLACEHOLDER-"):
                continue
            if state.unexplored_actions():
                return sid
        for sid, state in self.external_states.items():
            if state.unexplored_actions():
                return sid
        return None

    def _discovery_order(self, state_id: str) -> int:
        """Position of a state in discovery order; -1 when unknown."""
        try:
            return list(self.states).index(state_id)
        except ValueError:
            return -1

    def get_next_action(
        self,
        state_id: Optional[str] = None,
        memory: Any = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Deterministic action selection: highest-priority unexplored action.
        Returns action dict compatible with ToolExecutor.
        """
        # A boundary that has spent its allowance outranks everything: any other
        # action would be taken inside a system app the run has no business in.
        if self._boundary_return_required:
            self._boundary_return_required = False
            return self._return_to_target_action()

        sid = state_id or self._current_state_id
        state = self._lookup_state(sid) if sid else None
        if state is None:
            pending = self._pending_state_id()
            if pending:
                self._current_state_id = pending
                return self.get_next_action(pending, memory)
            return self._backtrack_action(memory)

        unexplored = state.unexplored_actions()
        if not unexplored:
            back = self._backtrack_action(memory)
            if back:
                return back
            pending = self._pending_state_id()
            if pending and pending != sid:
                # The device is on `sid`, not on `pending`. Returning
                # `pending`'s action here would hand the executor a tap for a
                # control that is not on screen: it cannot match, so
                # record_action() never resolves it, and the same action is
                # re-selected forever. Measured on the mock app: 20 of 30
                # actions were spent tapping "Continue" on a Settings screen
                # that has no Continue button, and the Update branch was
                # never reached. Navigate there instead (§13).
                return self._navigate_toward(pending, sid)
            return None

        logger.info(
            "[Explorer] Current state: %s type=%s",
            sid, state.semantic_type,
        )
        logger.info("[Explorer] Actionable elements found: %d", len(unexplored))
        # §P34: where the walk stands in the sample, and how much of the sample
        # is still unexplored. Together these are the two numbers that say
        # whether a run is making progress INTO the app or circling its surface.
        logger.info(
            "[DAE][TARGET] package=%s state=%s depth=%d",
            self.package_name, state.ownership or "TARGET_APP", state.depth,
        )
        logger.info(
            "[DAE][EXPLORE] unexplored_target_actions=%d",
            sum(
                len(s.unexplored_actions()) for s in self.states.values()
                if (s.ownership or "TARGET_APP") == "TARGET_APP"
            ),
        )

        ranked = ActionPrioritizer.rank_actions(
            unexplored, self.profile, state.semantic_type,
            context_text=state.visible_text_summary,
        )

        # ── Numeric keypad: enter the whole PIN in one action ─────────────────
        # A PIN pad is a single credential entry that happens to be spelled with
        # ten buttons. Taken one key per iteration the pad never fills: at ~11s
        # an action six digits cost a minute, and any detour resets the field.
        # The digits are pressed in one dispatch, then the screen is re-read.
        if _is_keypad_state(state) and not self._keypad_entered.get(sid):
            keys = _digit_keys(state.actionable_elements)
            digit = next((d for d in ("1", "2", "3") if d in keys), None)
            if digit is not None:
                self._keypad_entered[sid] = True
                key = keys[digit]
                logger.info(
                    "[Explorer] KEYPAD_ENTRY state=%s digits=%d key='%s' "
                    "(%d keys on screen)",
                    sid, PIN_ENTRY_LENGTH, digit, len(keys),
                )
                return {
                    "tool": "tap_sequence",
                    "text": digit * PIN_ENTRY_LENGTH,
                    "x": key.center_x,
                    "y": key.center_y,
                    "repeat": PIN_ENTRY_LENGTH,
                    "goal": "DEEP_EXPLORATION",
                    "reasoning": (
                        f"Numeric keypad on {sid}: entering a "
                        f"{PIN_ENTRY_LENGTH}-digit PIN in one action rather "
                        f"than one key per iteration"
                    ),
                    "confidence": 0.9,
                    "_source": "exploration_engine",
                    "_selected_by": "keypad_entry",
                    "_action_id": key.action_id,
                    "_state_id": sid,
                    "_bounds": key.bounds,
                }

        # ── Form completion: fill the fields, THEN submit ─────────────────────
        # A login screen only opens if the credentials arrive before the button
        # is pressed. Ranked purely on priority, "Login" outranks the two text
        # boxes above it, so the agent submitted an empty form, watched nothing
        # happen, burned the retry ladder and marked the only way into the app
        # as failed. While any input on this screen is still unfilled, submit
        # controls are held back.
        # The ordering is now UNCONDITIONAL. It used to apply only when a
        # submit control was RECOGNISED, so on a registration form - whose
        # button reads "REGISTER", deliberately not a credential submit - no
        # ordering happened at all. A plain field scores ~140 against a
        # captioned button's ~220, so the button went first and the walk
        # submitted an empty form, read the validation error as the app
        # refusing its data, and gave up on a screen it never had a chance on.
        #
        # Fields first is the floor: whatever else is on the screen, a form is
        # filled before it is committed.
        # ── Unfilled fields outrank filled ones ──────────────────────────────
        #
        # This used to take EVERY input, filled or not, and put the whole set
        # in front. Within that set the order is plain priority, which does not
        # know about fill state - so the two highest-priority boxes kept
        # winning and the ones below them were never reached.
        #
        # Measured on the Anubis payload's four-field credential form
        # (Full Name, Mobile Number, Mother Name, Date Of Birth): the run
        # dispatched ACT-148 Full Name, ACT-149 Mobile Number, then ACT-200
        # Full Name and ACT-201 Mobile Number again. Mother Name and Date Of
        # Birth were never attempted once - not failed, never dispatched - and
        # the form could not be completed however long the walk ran.
        #
        # `resolved` is the same notion of "filled" that _form_is_filled uses,
        # so the hold on submit controls and this ordering agree by
        # construction. Filled fields stay in the list, just behind the empty
        # ones: a form that gets cleared by a validation error still gets
        # re-entered.
        #
        # Within the unfilled set, fewest attempts first, so a box that cannot
        # be typed into - a date picker that opens a calendar rather than a
        # keyboard, say - falls behind the ones that can, instead of absorbing
        # every remaining action.
        all_inputs = [a for a in ranked if a.action_type == "input"]
        unfilled = [a for a in all_inputs if not a.resolved]
        filled = [a for a in all_inputs if a.resolved]
        # Then top to bottom, as a person fills a form.
        unfilled.sort(key=lambda a: (a.fill_attempts, a.center_y, a.center_x))
        pending_inputs = unfilled + filled
        # The hold is gated on `unfilled`, NOT on `pending_inputs`.
        #
        # `pending_inputs` keeps the already-filled fields so a form cleared by
        # a validation error is re-entered, which is right - but it is therefore
        # non-empty on ANY screen that has an input at all. Gating the hold on
        # it made `ranked = pending_inputs + rest + held` unconditional: the
        # commit control was pushed behind every field on every pass, and the
        # `elif _form_is_filled(state)` branch below - the half that actually
        # presses the button - became unreachable on exactly the screens it was
        # written for.
        #
        # Measured on the Anubis payload's four-field Challan Details form
        # (Full Name / Mobile Number / Mother Name / Date Of Birth, button
        # "Get Details"): the button was re-DISCOVERED on every observation -
        # ACT-176, ACT-248, ACT-332, ACT-416, ACT-512, ACT-608 across STATE-010
        # to STATE-015 - and never once SELECTED. Each type_text minted a new
        # state whose inputs were unexplored again, so the walk re-filled the
        # same four boxes until the budget ran out. The form was completed
        # repeatedly and submitted never.
        ready_to_commit = False
        if unfilled:
            held = [a for a in ranked if _is_form_commit_action(a)]
            rest = [
                a for a in ranked
                if a.action_type != "input" and not _is_form_commit_action(a)
            ]
            logger.info(
                "[Explorer] FORM_ORDER state=%s - %d unfilled before %d "
                "already-filled: %s",
                sid, len(unfilled), len(filled),
                [a.label for a in unfilled],
            )
            logger.info(
                "[Explorer] FORM_FILL_FIRST state=%s - %d input(s) before "
                "%d commit control(s): %s",
                sid, len(pending_inputs), len(held),
                [a.label for a in pending_inputs],
            )
            ranked = pending_inputs + rest + held
        elif _form_is_filled(state):
            # ── The form is complete: commit it NOW ───────────────────────────
            # The mirror image of the rule above, and the half that was
            # missing. Once every field is filled the hold is released, but
            # release only put the button back into plain priority order -
            # where on a login screen it competes with "Forgot Password",
            # "Register" and a language picker, all of which score comparably.
            # A measured run filled both boxes and then spent its remaining
            # actions on the links around the button it had just made
            # pressable, so the credentials were never submitted and the app
            # was reported as never leaving its login screen.
            #
            # A filled form has exactly one thing left to do.
            commits = [a for a in ranked if _is_form_commit_action(a)]
            if commits:
                logger.info(
                    "[Explorer] FORM_COMPLETE state=%s - all %d input(s) "
                    "filled, promoting commit control(s): %s",
                    sid,
                    sum(1 for a in state.actionable_elements
                        if a.action_type == "input"),
                    [a.label for a in commits],
                )
                # "I agree to the terms" is part of the form: pressed first, the
                # button is refused and the walk has no second reason to try it.
                consents = [
                    a for a in ranked
                    if a.action_type == "check" and a.checked is False
                    and not a.resolved and a not in commits
                ]
                leading = consents + commits
                ready_to_commit = True
                ranked = leading + [a for a in ranked if a not in leading]
            else:
                # The rest of the form, button included, is below the fold.
                ranked.sort(key=lambda a: a.action_type != "scroll")

        # ── Fair scheduling: clicks must not starve scroll ────────────────────
        # rank_actions puts clicks above scroll and the loop below returns the
        # first candidate, so on a screen that keeps yielding clickable nodes
        # the scroll entry is never reached. A measured run discovered 13 scroll
        # actions and executed none, leaving everything below the fold unseen.
        #
        # After a state has been worked several times, a pending scroll is
        # promoted to the front ONCE per scroll action. Clicks still lead on
        # first contact, which keeps the natural
        # click -> click -> scroll -> new content -> click order.
        visits = state.visit_count
        # A finished form is the exception: filling it took the visits, and
        # scrolling away from its button is how it was never submitted.
        if (
            visits > _SCROLL_FAIRNESS_VISITS
            and not pending_inputs
            and not ready_to_commit
        ):
            pending_scrolls = [
                a for a in ranked
                if a.action_type == "scroll"
                and self._scroll_depth.get(sid, 0) < ExplorationBudget.MAX_SCROLL_DEPTH
            ]
            if pending_scrolls:
                logger.info(
                    "[Explorer] SCROLL_FAIRNESS state=%s visits=%d - promoting "
                    "%d pending scroll action(s) ahead of clicks",
                    sid, visits, len(pending_scrolls),
                )
                rest = [a for a in ranked if a not in pending_scrolls]
                ranked = pending_scrolls + rest

        # ── Repeated-visit enforcement ────────────────────────────────────────
        # MAX_REPEATED_STATE_VISITS was declared but never read; a live run
        # visited STATE-001 seventeen times. Past the limit this screen stops
        # being offered its own actions and the walk is pushed elsewhere, so a
        # sticky screen cannot absorb the budget. The remaining actions are left
        # unresolved on purpose - they stay available if the walk returns with a
        # different approach, and the run does NOT terminate (invariant 1).
        #
        # Filling a field is two visits (one to type, one to check) and is
        # progress, so filled fields raise the limit. Without that a form of more than five fields was abandoned
        # half-filled, and no KYC form could ever be submitted.
        visit_limit = ExplorationBudget.MAX_REPEATED_STATE_VISITS + sum(
            2 for a in state.actionable_elements
            if a.action_type == "input" and a.resolved
        )
        if visits > visit_limit:
            logger.info(
                "[Explorer] MAX_REPEATED_STATE_VISITS state=%s visits=%d/%d - "
                "diverting (%d action(s) left pending)",
                sid, visits, visit_limit, len(unexplored),
            )
            # Only a real parent counts as a diversion. _navigate_toward() is
            # deliberately NOT used here: it presses back, and this state still
            # has its own pending actions, so backing out of it risks leaving
            # the app to reach work that is already under the cursor.
            diverted = self._backtrack_action(memory)
            if diverted:
                return diverted
            # Nowhere else to go: fall through and keep working this screen
            # rather than stopping with reachable work outstanding.

        # ── Victim filter ────────────────────────────────────────────────────
        # CANCEL / DENY / CLOSE are held back, not deleted. A victim does not
        # cancel while any affirmative control is still untried; once they are
        # all tried (or blocked) the negatives come back, because a screen with
        # nothing left but Cancel still has to be left somehow, and pressing
        # back would abandon a boundary prompt the sample is waiting on.
        from sudarshan_core.engines.agentic.victim_policy import is_victim_rejected

        rejected = [
            a for a in ranked
            # A field is never a refusal: "Flat / House No" is not a "No".
            if is_victim_rejected(a.victim_score)
            and a.action_type not in ("scroll", "input")
        ]
        if rejected:
            remaining = [a for a in ranked if a not in rejected]
            usable = [
                a for a in remaining
                if not a.blocked
                and not a.unreachable
                and a.execution_attempts < ExplorationBudget.MAX_RETRIES_PER_ACTION
            ]
            if usable:
                logger.info(
                    "[VSE] state=%s deferring %d declining action(s) (%s) - "
                    "%d affirmative option(s) still open",
                    sid, len(rejected),
                    ", ".join(a.label for a in rejected[:4]),
                    len(usable),
                )
                ranked = remaining + rejected
            else:
                logger.info(
                    "[VSE] state=%s affirmative options exhausted - "
                    "declining action(s) released",
                    sid,
                )

        for action in ranked:
            tool = "click_text"
            target = action.label
            # Never tap a control that ends the process under analysis. This is
            # a hard block rather than a score penalty because a penalty only
            # postpones it: "Close app" on an ANR dialog was reached once the
            # dialog's other controls were exhausted, and killing the sample
            # mid-form silences every hook for the rest of the budget.
            if _terminates_sample(target):
                action.blocked = True
                logger.info(
                    "[VSE] state=%s BLOCKED terminating control %r - tapping it "
                    "would end the app under analysis",
                    sid, (target or "")[:60],
                )
                continue
            if action.action_type == "input":
                tool = "type_text"
            elif action.action_type == "check":
                tool = "click_text"
            elif action.action_type == "scroll":
                depth = self._scroll_depth.get(sid, 0)
                if depth >= ExplorationBudget.MAX_SCROLL_DEPTH:
                    action.blocked = True
                    continue
                self._scroll_depth[sid] = depth  # will increment in record_action
                logger.info("[Explorer] Selected action: SCROLL %s", action.label)
                return {
                    "tool": "scroll",
                    "direction": action.scroll_direction or "down",
                    "goal": "DEEP_EXPLORATION",
                    "reasoning": f"Scroll exploration: {action.label} (depth={depth})",
                    "confidence": action.priority / 100.0,
                    "_source": "exploration_engine",
                    "_action_id": action.action_id,
                    "_state_id": sid,
                }
            elif action.action_type == "menu":
                self.menus_explored += 1

            # Skip escaping actions
            if memory and hasattr(memory, "is_escaping_action"):
                if memory.is_escaping_action(tool, target):
                    action.blocked = True
                    continue

            action.selected = True
            logger.info(
                "[Explorer] Selected action: %s (role=%s priority=%s)",
                target, action.semantic_role, action.priority,
            )
            return {
                "tool": tool,
                "text": target,
                "x": action.center_x,
                "y": action.center_y,
                # Resolved at discovery from the field's password flag and its
                # caption. Without it the executor fell back to the element
                # label, which on a WebView login screen is not a FORM_VALUES
                # key, so every field received the same placeholder and no
                # login could succeed.
                **(
                    {
                        "field_hint": action.field_kind,
                        # Carried alongside field_hint, never instead of it, so
                        # the executor can size the value: "password" is the
                        # same hint for a 4-digit MPIN and a login password,
                        # and typing six digits into the first is a validation
                        # error the walk would misread as a refused login.
                        "field_type": action.field_type,
                        "field_min_length": action.field_min_length,
                        "field_max_length": action.field_max_length,
                        "field_numeric_only": action.field_numeric_only,
                        "resource_id": action.resource_id,
                        "node_id": action.node_id,
                    }
                    if action.action_type == "input" and action.field_kind
                    else {}
                ),
                "goal": "DEEP_EXPLORATION",
                "reasoning": (
                    f"Explore {action.action_type} '{target}' "
                    f"(role={action.semantic_role}, priority={action.priority}, "
                    f"source={action.detection_source})"
                ),
                "confidence": action.confidence,
                "_source": "exploration_engine",
                "_selected_by": "exploration_graph",
                "_action_id": action.action_id,
                "_state_id": sid,
                "_semantic_role": action.semantic_role,
                "_detection_source": action.detection_source,
                "_bounds": action.bounds,
                # These coordinates came from the observation of the screen the
                # device is on, so click_text may tap them without re-dumping
                # the hierarchy. Cleared by retry_payload on escalation.
                "_geometry_trusted": bool(
                    action.center_x and action.center_y and action.bounds
                ),
                "_executable_type": (
                    "TYPE_TEXT" if action.action_type == "input" else "TAP"
                ),
                "_pipeline_debug": {
                    "candidate_discovered": True,
                    "semantic_role": action.semantic_role,
                    "confidence": action.confidence,
                    "priority": action.priority,
                    "detection_source": action.detection_source,
                    "enabled": True,
                    "clickable": action.is_clickable,
                    "bounds": action.bounds,
                },
            }

        return self._backtrack_action(memory)

    def _navigate_toward(
        self, target_state_id: str, current_state_id: str,
    ) -> Optional[Dict[str, Any]]:
        """
        Walk back toward a state that still has unexplored actions.

        An action only means anything on the screen that owns it, so reaching
        `target_state_id` is a navigation problem, not a selection one. We do
        not know the edge sequence back to it, so we press back one step and
        let the next observe() re-identify wherever we land - the graph is
        re-entrant, and the pending state stays pending until it is reached.

        Bounded by MAX_BACKTRACKS so an app that swallows the back key cannot
        turn this into an infinite walk.
        """
        if self._backtrack_count >= ExplorationBudget.MAX_BACKTRACKS:
            logger.info(
                "[Explorer] Navigation budget exhausted (%d/%d); "
                "leaving %s unexplored",
                self._backtrack_count, ExplorationBudget.MAX_BACKTRACKS,
                target_state_id,
            )
            return None
        # Prefer walking the edges we actually recorded. Back is a guess about
        # the task stack; a successful edge is a route we have already driven.
        forward = self._replay_route(current_state_id, target_state_id)
        if forward is not None:
            return forward

        if self._at_target_root(current_state_id):
            # Same reason as _backtrack_action: back exits the app from here,
            # so it cannot navigate toward another of its states.
            logger.info(
                "[Explorer] At target root %s - cannot press back toward %s",
                current_state_id, target_state_id,
            )
            return None
        self._backtrack_count += 1
        # Re-identified from the next observation rather than assumed.
        self._current_state_id = None
        logger.info(
            "[Explorer] NAVIGATE from=%s toward=%s (press_back %d/%d)",
            current_state_id, target_state_id,
            self._backtrack_count, ExplorationBudget.MAX_BACKTRACKS,
        )
        return {
            "tool": "press_back",
            "goal": "BACKTRACK",
            "reasoning": (
                f"Navigate from {current_state_id} toward {target_state_id}, "
                f"which still has unexplored actions"
            ),
            "confidence": 0.8,
            "_source": "exploration_engine",
            "_selected_by": "navigation",
            "_state_id": target_state_id,
        }

    def _replay_route(
        self, from_state_id: str, to_state_id: str,
    ) -> Optional[Dict[str, Any]]:
        """
        Re-drive the first hop of a known-good route to `to_state_id`.

        The graph records every successful transition as an edge, so when a
        screen's own actions are exhausted but another screen still has pending
        work, there is usually a route already proven by this run: on
        InsecureBankv2, STATE-001 -'More options'-> STATE-002 -'Preferences'->
        STATE-003. Backtracking cannot use it - `press_back` from the launch
        Activity leaves the app - and without it a measured run sat on a fully
        explored root and burned 37 fallback scrolls while FilePrefActivity
        still held six unexplored actions.

        Returns the first hop as a dispatchable action, or None when no
        recorded route exists.
        """
        if not from_state_id or not to_state_id or from_state_id == to_state_id:
            return None

        adjacency: Dict[str, List[ExplorationEdge]] = {}
        for e in self.edges:
            if e.status != "success":
                continue
            if not e.source_state_id or not e.target_state_id:
                continue
            if e.source_state_id == e.target_state_id:
                continue
            adjacency.setdefault(e.source_state_id, []).append(e)

        # Breadth-first: the shortest proven route costs the fewest actions.
        queue: Deque[Tuple[str, Optional[ExplorationEdge]]] = deque(
            [(from_state_id, None)]
        )
        seen = {from_state_id}
        while queue:
            node, first_edge = queue.popleft()
            for edge in adjacency.get(node, []):
                nxt = edge.target_state_id
                if nxt in seen:
                    continue
                hop = first_edge or edge
                if nxt == to_state_id:
                    return self._action_for_edge(hop, to_state_id)
                seen.add(nxt)
                queue.append((nxt, hop))
        return None

    def _action_for_edge(
        self, edge: ExplorationEdge, destination_state_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Rebuild a dispatchable action from a recorded edge."""
        source = self._lookup_state(edge.source_state_id)
        if source is None:
            return None
        item = None
        for a in source.actionable_elements:
            if edge.action_id and a.action_id == edge.action_id:
                item = a
                break
            if not edge.action_id and a.label == edge.target_description:
                item = a
                break
        if item is None:
            return None

        self._backtrack_count += 1
        logger.info(
            "[Explorer] NAVIGATE_ROUTE %s -> %s via '%s' (toward %s)",
            edge.source_state_id, edge.target_state_id, item.label,
            destination_state_id,
        )
        return {
            "tool": "type_text" if item.action_type == "input" else "click_text",
            "text": item.label,
            "x": item.center_x,
            "y": item.center_y,
            "goal": "BACKTRACK",
            "reasoning": (
                f"Replay known route {edge.source_state_id}->"
                f"{edge.target_state_id} via '{item.label}' to reach "
                f"{destination_state_id}, which still has unexplored actions"
            ),
            "confidence": item.confidence,
            "_source": "exploration_engine",
            "_selected_by": "route_replay",
            # Deliberately no _action_id: this is navigation over an already
            # explored edge, not a fresh attempt at that action, and it must not
            # be recorded as one.
            "_state_id": edge.source_state_id,
            "_bounds": item.bounds,
            "_geometry_trusted": bool(
                item.center_x and item.center_y and item.bounds
            ),
        }

    # ── Credential retry ─────────────────────────────────────────────────────

    def note_login_attempt(self, state_id: str) -> None:
        """Record that a submit control was pressed on a credential screen."""
        self.login_attempts += 1
        self._login_state_id = state_id
        logger.info(
            "[ExplorationGraph] LOGIN_ATTEMPT %d on %s",
            self.login_attempts, state_id,
        )

    def note_login_outcome(
        self, screen_text: str, current_state_id: str, activity_changed: bool,
    ) -> str:
        """
        Judge a submitted credential form, and re-arm it if nothing was said.

        The rule the run follows: an app that SAYS the credentials are wrong has
        answered, and the branch is closed. An app that says nothing and stays
        where it was has not - the submit may have raced the keyboard, the field
        may have been cleared, the value may simply not have been accepted yet -
        so a fresh identity is generated and the form is offered again.

        Returns "rejected", "accepted", "retry" or "unknown".
        """
        from sudarshan_core.engines.agentic.credentials import (
            get_vault, login_rejected, login_succeeded_hint,
        )

        if login_rejected(screen_text):
            self.login_outcome = "rejected"
            logger.info(
                "[ExplorationGraph] LOGIN_REJECTED after %d attempt(s) - the "
                "app stated the credentials are invalid; not retrying",
                self.login_attempts,
            )
            self.profile.add_workflow("credential_rejection")
            return "rejected"

        if activity_changed or login_succeeded_hint(screen_text):
            self.login_outcome = "accepted"
            logger.info(
                "[ExplorationGraph] LOGIN_ACCEPTED after %d attempt(s) - "
                "authenticated surface reached",
                self.login_attempts,
            )
            self.profile.add_workflow("authenticated_session")
            return "accepted"

        if self.login_attempts >= ExplorationBudget.MAX_LOGIN_ATTEMPTS:
            self.login_outcome = "exhausted"
            logger.info(
                "[ExplorationGraph] LOGIN_ATTEMPTS_EXHAUSTED (%d/%d) - the app "
                "neither accepted nor rejected the credentials; moving on",
                self.login_attempts, ExplorationBudget.MAX_LOGIN_ATTEMPTS,
            )
            return "unknown"

        # Nothing was said. Re-arm the form with a new identity.
        state = self._lookup_state(self._login_state_id or current_state_id)
        if state is None:
            return "unknown"
        self.login_outcome = "retrying"
        get_vault(self.package_name).regenerate()
        rearmed = 0
        for a in state.actionable_elements:
            if a.action_type == "input" or _is_submit_action(a):
                a.explored = a.verified = a.failed = a.blocked = False
                a.execution_attempts = 0
                rearmed += 1
        if rearmed:
            state.explored = False
        logger.info(
            "[ExplorationGraph] LOGIN_RETRY attempt %d/%d - app said nothing; "
            "re-armed %d form action(s) on %s with new credentials",
            self.login_attempts + 1, ExplorationBudget.MAX_LOGIN_ATTEMPTS,
            rearmed, state.state_id,
        )
        return "retry"

    def _at_target_root(self, state_id: str = "") -> bool:
        """
        Whether `state_id` is the sample's task-root screen.

        Back is a graph edge everywhere else; here it is the exit. Android pops
        the task, so a `press_back` issued from the launch Activity does not
        travel to another state of the sample - it leaves the sample. A measured
        run did this 24 times, and each departure cost a launcher observation
        plus a relaunch (~10s) and explored nothing.

        Root is the FIRST target-app state this graph recorded, which is the
        screen the launcher opened. Deliberately not "has no parent_state_id":
        callers are not required to supply a parent, so that test would make
        every state a root and disable backtracking altogether.
        """
        sid = state_id or self._current_state_id or ""
        if not sid or not self._root_state_id:
            return False
        if sid == self._root_state_id:
            return True

        # Single-Activity WebView apps: back pops the ACTIVITY, not the page.
        #
        # Every app in the banking corpus renders its whole journey inside one
        # WebView in one Activity, so the login screen and the account screen
        # behind it share an activity name and there is no back entry for the
        # transition between them - pressing back from the signed-in screen
        # closes the app. A measured run did exactly that: it reached the
        # post-login keypad, pressed back, landed outside the sample and had to
        # relaunch, losing the session it had just obtained.
        #
        # Narrowed to WebView states on purpose. In a native Activity a dialog
        # is a separate window sharing the Activity name, and back genuinely
        # dismisses it - that is an edge worth walking.
        root = self._lookup_state(self._root_state_id)
        state = self._lookup_state(sid)
        if root is None or state is None:
            return False
        if (state.ownership or "TARGET_APP") != "TARGET_APP":
            return False
        if not (state.is_webview and root.is_webview):
            return False
        return bool(
            state.activity_name
            and state.activity_name == root.activity_name
        )

    def _backtrack_action(self, memory: Any = None) -> Optional[Dict[str, Any]]:
        """Press back to explore remaining branches."""
        # §P19: backtracking is a way of moving around INSIDE the sample. From
        # a system surface, back is not a traversal of the exploration graph -
        # it is one step through somebody else's navigation stack, and a run
        # that presses it repeatedly is the Settings-recovery loop §P24
        # forbids. The boundary return path owns that case and relaunches the
        # sample outright.
        current = self._lookup_state(self._current_state_id)
        if current is not None and (current.ownership or "TARGET_APP") != "TARGET_APP":
            logger.info(
                "[DAE][BACKTRACK] refused state=%s ownership=%s - back from a "
                "system surface is not graph traversal; boundary return owns "
                "this case",
                current.state_id, current.ownership,
            )
            self._boundary_return_required = True
            return None
        if self._at_target_root():
            logger.info(
                "[Explorer] At target root %s - not backtracking (back would "
                "leave the app, not traverse it)",
                self._current_state_id,
            )
            return None
        if self._backtrack_count >= ExplorationBudget.MAX_BACKTRACKS:
            logger.info(
                "[Explorer] Backtracking exhausted (%d/%d)",
                self._backtrack_count, ExplorationBudget.MAX_BACKTRACKS,
            )
            return None
        while self._backtrack_stack:
            parent_id = self._backtrack_stack.pop()
            if parent_id == self._current_state_id:
                # Already here. Pressing back would not travel to this state, it
                # would leave it - and from a root Activity that means leaving
                # the app entirely. A measured run did exactly this: backtracked
                # "to" the LoginActivity it was already on, landed outside the
                # sample, and never got back. Its own actions are still pending,
                # so let the caller select one instead.
                logger.debug(
                    "[Explorer] Backtrack target %s is the current state - "
                    "not pressing back", parent_id,
                )
                continue
            if parent_id in self.states:
                parent = self.states[parent_id]
                if parent.unexplored_actions():
                    self._current_state_id = parent_id
                    self._backtrack_count += 1
                    logger.info(
                        "[Explorer] Backtracking... to %s (%d unexplored)",
                        parent_id, len(parent.unexplored_actions()),
                    )
                    return {
                        "tool": "press_back",
                        "goal": "BACKTRACK",
                        "reasoning": (
                            f"Backtrack to {parent_id} with "
                            f"{len(parent.unexplored_actions())} unexplored actions"
                        ),
                        "confidence": 0.8,
                        "_source": "backtrack",
                        "_state_id": parent_id,
                    }
        return None

    def has_unexplored_work(self) -> bool:
        """True if any state has unresolved actions or backtrack is possible."""
        for state in self.states.values():
            if state.state_id.startswith("PLACEHOLDER-"):
                continue
            if state.unresolved_actions():
                return True
        for state in self.external_states.values():
            if state.unresolved_actions():
                return True
        for parent_id in self._backtrack_stack:
            if parent_id in self.states:
                if self.states[parent_id].unexplored_actions():
                    return True
        return False

    def coverage_metrics(self) -> Dict[str, Any]:
        states_discovered = len([
            s for s in self.states.values()
            if not s.state_id.startswith("PLACEHOLDER-")
        ]) + len(self.external_states)
        states_explored = sum(1 for s in self.states.values() if s.explored)
        actions_discovered = sum(
            len(s.actionable_elements) for s in self.states.values()
        )
        actions_explored = sum(
            sum(1 for a in s.actionable_elements if a.explored)
            for s in self.states.values()
        )
        actions_failed = sum(
            sum(1 for a in s.actionable_elements if a.failed)
            for s in self.states.values()
        )
        actions_blocked = sum(
            sum(1 for a in s.actionable_elements if a.blocked)
            for s in self.states.values()
        )
        actions_unresolved = sum(
            len(s.unresolved_actions()) for s in self.states.values()
        )
        branches_completed = sum(
            1 for s in self.states.values()
            if s.explored or not s.unexplored_actions()
        )
        coverage_pct = 0.0
        if actions_discovered > 0:
            coverage_pct = round(actions_explored / actions_discovered * 100, 1)

        # ── Target-app figures (§P26) ────────────────────────────────────────
        # Kept strictly separate from the totals above, which fold in external
        # and boundary screens. "How deep did the victim get INSIDE the sample"
        # is the run's headline metric, and a permission dialog answered on the
        # way must not be able to raise it.
        target_states = [
            s for s in self.states.values()
            if not s.state_id.startswith("PLACEHOLDER-")
            and (s.ownership or "TARGET_APP") == "TARGET_APP"
        ]
        max_depth = max((s.depth for s in target_states), default=0)
        target_actions_executed = sum(
            sum(1 for a in s.actionable_elements if a.executed)
            for s in target_states
        )
        # A branch is a distinct path through the app: a leaf of the traversal
        # tree, plus every branch that was stopped at a boundary. Counting
        # leaves rather than nodes is what makes "9 branches" mean nine
        # journeys rather than nine screens.
        #
        # Leaves are NOT required to be finished. A run whose budget expires
        # part-way down its deepest path still followed that path, and
        # requiring exhaustion here reported 0 branches for a walk that had
        # visibly worked eight states. Whether a branch finished is the
        # separate `completed_branches` figure below.
        parents = {
            s.parent_state_id for s in target_states if s.parent_state_id
        }
        leaf_states = [s for s in target_states if s.state_id not in parents]
        completed_branches = [
            s for s in target_states
            if getattr(s, "branch_status", "") == BranchStatus.COMPLETED.value
        ]
        target_permissions = sum(
            1 for s in self.states.values()
            if s.semantic_type == "SYSTEM_PERMISSION"
        )

        return {
            "max_target_app_depth": max_depth,
            "target_app_states_explored": len(target_states),
            "target_app_branches_explored": (
                len(leaf_states) + self.branches_blocked
            ),
            "target_app_actions_executed": target_actions_executed,
            "target_app_forms_completed": len(self._forms_completed),
            "target_app_permissions_handled": target_permissions,
            "external_boundaries_reached": len(self.boundary_events),
            "blocked_branches": self.branches_blocked,
            "completed_branches": len(completed_branches),
            "loop_events": len(self.loop_events),
            "runtime_events": max(
                self.runtime_events_observed,
                sum(e.runtime_event_count for e in self.edges),
            ),
            "target_app_depth_definition": (
                "screens of the target package traversed from the launched "
                "screen (depth 0); boundary and external screens excluded"
            ),
            "target_app_branch_definition": (
                "leaves of the target-app traversal tree (distinct paths "
                "followed), plus branches stopped at an external boundary"
            ),
            "states_discovered": states_discovered,
            "states_explored": states_explored,
            "states_blocked": self.branches_blocked,
            "actionable_elements_discovered": actions_discovered,
            "actionable_elements_executed": actions_explored,
            "actionable_elements_explored": actions_explored,
            "actionable_elements_failed": actions_failed,
            "actionable_elements_blocked": actions_blocked,
            "actionable_elements_unresolved": actions_unresolved,
            "actions_attempted": self.actions_attempted,
            "actions_successful": self.actions_successful,
            "actions_failed": self.actions_failed,
            "branches_completed": branches_completed,
            "branches_blocked": self.branches_blocked,
            "scroll_regions_explored": self.scroll_regions_explored,
            "dialogs_explored": self.dialogs_explored,
            "menus_explored": self.menus_explored,
            "tabs_explored": self.tabs_explored,
            "webviews_explored": self.webviews_explored,
            "permissions_observed": self.permissions_observed,
            "suspicious_permissions": sum(
                1 for m in self.evidence_moments
                if m.moment_type == EvidenceMomentType.SUSPICIOUS_PERMISSION.value
            ),
            "external_urls_observed": len(self.profile.discovered_urls),
            "external_apks_detected": len(self.secondary_apks),
            "external_install_requests": sum(
                1 for m in self.evidence_moments
                if m.moment_type == EvidenceMomentType.EXTERNAL_APK_INSTALL_REQUEST.value
            ),
            "vpn_requests": sum(
                1 for m in self.evidence_moments
                if m.moment_type == EvidenceMomentType.VPN_REQUEST.value
            ),
            "evidence_moments": len(self.evidence_moments),
            "exploration_coverage_percent": coverage_pct,
            "exploration_coverage_definition": (
                "actionable_elements_explored / actionable_elements_discovered * 100"
            ),
            "stop_reason": self.stop_reason.value if self.stop_reason else "",
        }

    def record_secondary_apk(
        self,
        filename: str,
        sha256: str,
        source_package: str = "",
        blocked: bool = False,
    ) -> Dict[str, Any]:
        record = {
            "filename": filename,
            "sha256": sha256,
            "source_package": source_package or self.package_name,
            "blocked_by_policy": blocked,
            "parent_package": self.package_name,
        }
        if len(self.secondary_apks) < ExplorationBudget.MAX_SECONDARY_APKS:
            self.secondary_apks.append(record)
        return record

    def link_screenshot_to_moment(
        self, moment_id: str, screenshot_id: str
    ) -> None:
        for m in self.evidence_moments:
            if m.evidence_moment_id == moment_id:
                if screenshot_id not in m.screenshot_ids:
                    m.screenshot_ids.append(screenshot_id)

    def _placeholder_state(
        self,
        semantic_type: str,
        ownership: str,
        activity: str,
        foreground_package: str,
    ) -> ExplorationState:
        """Lightweight state for non-explorable screens (home, crash)."""
        pid = f"PLACEHOLDER-{ownership}"
        if pid not in self.states:
            self.states[pid] = ExplorationState(
                state_id=pid,
                screen_hash="placeholder",
                ui_tree_hash="placeholder",
                activity_name=activity,
                package_name=self.package_name,
                foreground_package=foreground_package,
                visible_text_summary="",
                semantic_type=semantic_type,
                ownership=ownership,
                explored=True,
            )
        self._current_state_id = pid
        return self.states[pid]

    def _record_transition_event(
        self,
        event_type: str,
        fg_package: str,
        activity: str,
        elapsed_ts: str,
        ownership: str,
    ) -> None:
        self._transition_events.append({
            "event_type": event_type,
            "timestamp": elapsed_ts,
            "foreground_package": fg_package,
            "activity": activity,
            "ownership": ownership,
            "target_package": self.package_name,
        })

    def _record_crash_event(
        self,
        activity: str,
        fg_package: str,
        elapsed_ts: str,
        ownership: str,
    ) -> None:
        self._crash_events.append({
            "event_type": "APP_CRASH",
            "timestamp": elapsed_ts,
            "package": self.package_name,
            "activity": activity,
            "foreground_package": fg_package,
            "ownership": ownership,
            "crash_type": ownership,
        })

    def _observe_external(
        self,
        obs: Any,
        semantic_type: str,
        fg: str,
        activity: str,
        visible: str,
        ui_nodes: List[Any],
        ownership: str,
        parent_state_id: str,
        entry_action: str,
        elapsed_ts: str,
    ) -> ExplorationState:
        """Record external-app state in separate external graph."""
        screen_hash, ui_tree_hash = compute_composite_state_signature(
            activity, fg, ui_nodes,
            webview_sig="webview" if getattr(obs, "is_webview", False) else "",
        )

        # Deduplicate external states
        for sid, state in self.external_states.items():
            if state.screen_hash == screen_hash and state.ui_tree_hash == ui_tree_hash:
                state.visit_count += 1
                return state

        ext_id = f"EXT-{len(self.external_states) + 1:03d}"
        # The departure is recorded BEFORE the external state is filed, so the
        # event can still name the target-app screen the victim was standing on
        # when the sample sent them away.
        self._record_boundary_event(
            foreground_package=fg,
            activity=activity,
            semantic_type=semantic_type,
            ownership=ownership,
            visible=visible,
            elapsed_ts=elapsed_ts,
            external_state_id=ext_id,
            screenshot_ref=str(getattr(obs, "screenshot_path", "") or ""),
        )
        state = ExplorationState(
            state_id=ext_id,
            screen_hash=screen_hash,
            ui_tree_hash=ui_tree_hash,
            activity_name=activity,
            package_name=fg,
            foreground_package=fg,
            visible_text_summary=visible,
            semantic_type=semantic_type,
            ownership=ownership,
            actionable_elements=[],
            timestamp=elapsed_ts,
            parent_state_id=parent_state_id,
            entry_action=entry_action,
            explored=True,
        )
        self.external_states[ext_id] = state

        self._record_transition_event(
            f"TARGET_TO_EXTERNAL:{fg}",
            fg, activity, elapsed_ts, ownership,
        )

        # Link from target state if parent known
        if parent_state_id and parent_state_id in self.states:
            self.edges.append(ExplorationEdge(
                edge_id=self._next_edge_id(),
                source_state_id=parent_state_id,
                target_state_id=ext_id,
                action_type="external_transition",
                target_description=f"launched {fg}",
                result="external",
                timestamp=elapsed_ts,
            ))

        # Detect evidence moments on external screens
        moments = self._detector.detect(obs, semantic_type, ext_id, elapsed_ts)
        for m in moments:
            self.evidence_moments.append(m)
            self._journey.add_moment(m)

        return state

    def to_dict(self) -> Dict[str, Any]:
        return {
            "states": [s.to_dict() for s in self.states.values()],
            "external_states": [s.to_dict() for s in self.external_states.values()],
            "edges": [e.to_dict() for e in self.edges],
            "action_results": list(self.action_results),
            "application_profile": self.profile.to_dict(),
            "evidence_moments": [m.to_dict() for m in self.evidence_moments],
            "secondary_apks": list(self.secondary_apks),
            "victim_journey": self._journey.to_dict(),
            "coverage": self.coverage_metrics(),
            "current_state_id": self._current_state_id,
            "home_observations": self._home_observation_count,
            "home_screenshots": self._home_screenshot_count,
            "crash_events": list(self._crash_events),
            "transition_events": list(self._transition_events),
            "boundary_events": list(self.boundary_events),
            "loop_events": list(self.loop_events),
            "dynamic_status": self.dynamic_status().value,
        }

    def dynamic_status(self, instrumentation_ok: bool = True) -> DynamicStatus:
        """
        What this run actually achieved, as a status rather than a boolean.

        Derived only from what was observed. In particular an INCOMPLETE or
        PARTIAL run is NOT a statement that the sample is safe (§P31): it says
        the victim did not get all the way in, which is a fact about the
        exploration and not about the application. The risk engine reads this
        alongside the evidence and applies its own floors.
        """
        # Anything the walk saw is evidence that it was watching: a departure to
        # the launcher, a boundary screen, a transition. Only a run that saw
        # NOTHING can honestly say the absence of findings is the absence of
        # observation.
        observed_anything = bool(
            self.states
            or self.external_states
            or self._transition_events
            or self._home_observation_count
        )
        if not instrumentation_ok and not observed_anything:
            return DynamicStatus.INSTRUMENTATION_FAILED

        cov = self.coverage_metrics()
        depth = cov["max_target_app_depth"]
        target_states = cov["target_app_states_explored"]
        blocked = cov["blocked_branches"]

        if target_states == 0:
            # Launched, watched, and it never put a screen of its own in front
            # of the victim. Measured on a sample that backgrounds itself
            # immediately: six relaunches all landed back on the launcher.
            # That is self-hiding, which is a finding about the sample - so it
            # is reported as an INCOMPLETE exploration rather than as a failure
            # of the harness, which would read as "we learned nothing".
            if observed_anything:
                return DynamicStatus.INCOMPLETE
            return DynamicStatus.INSTRUMENTATION_FAILED
        # The sample ran and rendered exactly one screen with nothing on it to
        # press. That is an observation about the sample, not a failed run.
        if depth == 0 and target_states == 1 and not cov[
            "actionable_elements_discovered"
        ]:
            return DynamicStatus.NO_BEHAVIOR
        if depth == 0:
            return DynamicStatus.INCOMPLETE
        if blocked or cov["actionable_elements_unresolved"] or self.loop_events:
            return DynamicStatus.PARTIAL
        return DynamicStatus.COMPLETE

    def to_mermaid(self) -> str:
        if not self.states:
            return "graph TD\n  Empty[No states discovered]"
        lines = ["graph TD"]
        for state in self.states.values():
            short = state.state_id
            act = state.activity_name.split(".")[-1][:20]
            unexplored = len(state.unexplored_actions())
            lines.append(
                f'  {short}["{act} ({state.semantic_type}) u:{unexplored}"]'
            )
        for edge in self.edges:
            lines.append(
                f'  {edge.source_state_id} -->|{edge.action_type}| {edge.target_state_id}'
            )
        return "\n".join(lines)
