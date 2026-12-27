"""Choose which UI strings a profile keeps.

A profile holds a bounded number of strings, and an app may have thousands.
Keeping the first ones in alphabetical order let a clone hide: 120 filler
strings that sort early pushed every real label out. So the labels that a
baseline also has are kept first, then the strings that name a bank.
"""

from __future__ import annotations

from typing import FrozenSet, Iterable, List, Optional, Tuple

from sudarshan_core.engines.vide.baseline_store import get_baselines
from sudarshan_core.engines.vide.discriminative import _raw_identity_keys
from sudarshan_core.engines.vide.fuzzy import normalize

#: More than the baselines have distinct labels, so filler cannot evict one.
MAX_LABELS = 300

_Vocabulary = Tuple[FrozenSet[str], FrozenSet[str], int]
_cached: Optional[Tuple[object, _Vocabulary]] = None


def _vocabulary() -> _Vocabulary:
    """Baseline labels, bank names, and the most words any name has."""
    global _cached
    baselines = get_baselines()
    if _cached and _cached[0] is baselines:
        return _cached[1]
    labels = frozenset(normalize(s) for b in baselines for s in b.profile.strings) - {""}
    names = frozenset(key for b in baselines for key in _raw_identity_keys(b))
    vocabulary = labels, names, max((len(name.split()) for name in names), default=0)
    _cached = baselines, vocabulary
    return vocabulary


def keep_relevant(strings: Iterable[str], limit: int = MAX_LABELS) -> List[str]:
    """At most ``limit`` distinct strings, in the given order within each rank."""
    distinct = list(dict.fromkeys(strings))
    if len(distinct) <= limit:
        return distinct
    labels, names, longest = _vocabulary()
    shared: List[str] = []
    named: List[str] = []
    rest: List[str] = []
    seen = set()
    for value in distinct:
        key = normalize(value)
        words = key.split()
        if key in labels and key not in seen:
            seen.add(key)
            shared.append(value)
        elif any(
            " ".join(words[i:i + n]) in names
            for n in range(1, longest + 1)
            for i in range(len(words) - n + 1)
        ):
            named.append(value)
        else:
            rest.append(value)
    return (shared + named + rest)[:limit]
