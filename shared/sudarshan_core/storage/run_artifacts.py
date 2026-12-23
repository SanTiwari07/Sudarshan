"""
Publish the files of one analysis run as the files of its case.

A case is keyed by the APK's SHA-256, so scanning the same file again lands in
the same folder. Files used to be copied only when nothing with that name was
there, which kept the first run's evidence and screenshots forever: the report
then printed the new run's score beside the old run's evidence.
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Iterable, List, Optional, Set


def _files(root: Path) -> Set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} if root.is_dir() else set()


def publish_run_artifacts(sources: Iterable[Optional[Path]], case_dir: Path) -> List[str]:
    """
    Make ``case_dir`` hold exactly the files in ``sources`` (the first one to
    have a name wins). Returns the names a previous run left behind that this
    run does not have, so the caller can delete their stored copies too.
    """
    case_dir = Path(case_dir)
    found = [Path(s) for s in sources if s and Path(s).is_dir()]
    before = _files(case_dir)

    # When the sandbox wrote straight into the case folder, those files are the
    # new run's own and must not be cleared.
    if case_dir.resolve() not in {s.resolve() for s in found} and case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)

    written: Set[str] = set()
    for source in found:
        if source.resolve() == case_dir.resolve():
            written |= before
            continue
        for name in sorted(_files(source) - written):
            target = case_dir / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / name, target)
            written.add(name)
    return sorted(before - written)
