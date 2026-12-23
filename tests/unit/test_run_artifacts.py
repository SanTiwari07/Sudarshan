"""Scanning the same APK again must not leave the first run's files in the report."""
from sudarshan_core.storage.run_artifacts import publish_run_artifacts


def _tree(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _read(root):
    return {p.relative_to(root).as_posix(): p.read_text() for p in root.rglob("*") if p.is_file()}


def test_a_second_run_replaces_the_first(tmp_path):
    case = tmp_path / "case"
    first = _tree(tmp_path / "one", {"evidence.json": "one", "screenshots/0001_login.png": "a"})
    second = _tree(tmp_path / "two", {"evidence.json": "two", "screenshots/0001_home.png": "b"})
    manifest = _tree(tmp_path / "m", {"manifest.json": "m"})

    assert publish_run_artifacts([first, manifest], case) == []
    assert publish_run_artifacts([second, manifest], case) == ["screenshots/0001_login.png"]
    assert _read(case) == {"evidence.json": "two", "screenshots/0001_home.png": "b", "manifest.json": "m"}


def test_a_run_without_the_sandbox_drops_old_sandbox_evidence(tmp_path):
    case = _tree(tmp_path / "case", {"evidence.json": "old", "manifest.json": "old"})
    manifest = _tree(tmp_path / "m", {"manifest.json": "new"})
    assert publish_run_artifacts([None, manifest], case) == ["evidence.json"]
    assert _read(case) == {"manifest.json": "new"}


def test_a_run_that_wrote_into_the_case_folder_is_kept(tmp_path):
    case = _tree(tmp_path / "case", {"evidence.json": "this run"})
    manifest = _tree(tmp_path / "m", {"manifest.json": "m", "evidence.json": "other"})
    assert publish_run_artifacts([case, manifest], case) == []
    assert _read(case) == {"evidence.json": "this run", "manifest.json": "m"}


def test_missing_sources_are_ignored(tmp_path):
    assert publish_run_artifacts([tmp_path / "nope", None], tmp_path / "case") == []
