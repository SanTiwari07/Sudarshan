"""Choose which UI strings a profile keeps.

A profile holds a bounded number of strings, and an app may have thousands.
Keeping the first ones in alphabetical order let a clone hide: 120 filler
strings that sort early pushed every real label out. So the labels that a
baseline also has are kept first, then the strings that name a bank.
"""

from __future__ import annotations

from collections import Counter
from typing import Dict, FrozenSet, Iterable, List, Optional, Tuple

from sudarshan_core.engines.vide.baseline_store import get_baselines
from sudarshan_core.engines.vide.discriminative import _raw_identity_keys, names_bank
from sudarshan_core.engines.vide.fuzzy import normalize

#: More than the baselines have distinct labels, so filler cannot evict one.
MAX_LABELS = 300

#: Enough to show that an app uses a bank's name, and no more, so repeating one
#: name cannot push out another.
_MAX_PER_NAME = 10
#: A name further into a text than this is a mention, not a label.
_MAX_WORDS = 30

_Vocabulary = Tuple[FrozenSet[str], Dict[str, str], int]
_cached: Optional[Tuple[object, _Vocabulary]] = None


def _vocabulary() -> _Vocabulary:
    """Baseline labels, bank names with their origin, and the longest name's words."""
    global _cached
    baselines = get_baselines()
    if _cached and _cached[0] is baselines:
        return _cached[1]
    labels = frozenset(normalize(s) for b in baselines for s in b.profile.strings) - {""}
    names = {
        key: origin for b in baselines for key, (origin, _) in _raw_identity_keys(b).items()
    }
    vocabulary = labels, names, max((len(name.split()) for name in names), default=0)
    _cached = baselines, vocabulary
    return vocabulary


def keep_relevant(strings: Iterable[str], limit: int = MAX_LABELS) -> List[str]:
    """At most ``limit`` distinct strings, in the given order within each rank."""
    distinct = list(dict.fromkeys(strings))
    if len(distinct) <= limit:
        return distinct
    labels, names, longest = _vocabulary()
    first_words = {name.split()[0] for name in names if name}
    shared: List[str] = []
    named: List[str] = []
    rest: List[str] = []
    seen = set()
    uses: Counter = Counter()
    for value in distinct:
        key = normalize(value[:1000])
        if key in labels and key not in seen:
            seen.add(key)
            shared.append(value)
            continue
        words = key.split()[:_MAX_WORDS]
        if first_words.isdisjoint(words):
            rest.append(value)
            continue
        found = next(
            (
                name
                for n in range(longest, 0, -1)
                for i in range(len(words) - n + 1)
                if (name := " ".join(words[i:i + n])) in names
                and names_bank(name, names[name], value, key)
            ),
            None,
        )
        uses[found] += 1
        if found and uses[found] <= _MAX_PER_NAME:
            named.append(value)
        else:
            rest.append(value)
    return (shared + named + rest)[:limit]
