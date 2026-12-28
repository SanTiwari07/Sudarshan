"""Receiving a large file must not hold up everyone else's requests."""

import asyncio
import hashlib
import threading

import pytest
from starlette.datastructures import UploadFile


@pytest.mark.asyncio
async def test_hashing_an_upload_happens_off_the_event_loop(monkeypatch, tmp_path):
    import io

    from app.db import artifact_metadata
    from app.routes import upload
    from sudarshan_core.storage import artifact_storage

    here, used = threading.get_ident(), []
    real = hashlib.sha256

    class Hasher:
        def __init__(self):
            self.inner = real()

        def update(self, data):
            used.append(threading.get_ident())
            self.inner.update(data)

        def hexdigest(self):
            return self.inner.hexdigest()

    async def recorded(**_kwargs):
        return None

    monkeypatch.setattr(upload, "_UPLOADS_DIR", str(tmp_path))
    monkeypatch.setattr(upload.hashlib, "sha256", Hasher)
    monkeypatch.setattr(artifact_metadata, "record_artifact", recorded)
    store = artifact_storage.LocalArtifactStorage(str(tmp_path / "store"))
    monkeypatch.setattr(artifact_storage, "get_storage", lambda: store)

    body = b"PK\x03\x04" + bytes(range(256)) * 40000  # more than one 8 MB piece
    key, sha = await upload._receive_apk_for_job(UploadFile(io.BytesIO(body), filename="a.apk"), "job")

    assert sha == real(body).hexdigest()
    assert (tmp_path / "store" / key).read_bytes() == body
    assert len(used) == 2 and here not in used


@pytest.mark.asyncio
async def test_a_cancelled_upload_leaves_no_file_and_no_reservation(monkeypatch, tmp_path):
    import time

    from app.routes import upload

    writing, released, problems = asyncio.Event(), [], []
    loop, real = asyncio.get_running_loop(), hashlib.sha256

    class Slow:
        def __init__(self):
            self.inner = real()

        def update(self, data):
            loop.call_soon_threadsafe(writing.set)
            time.sleep(0.2)

    class Upload:
        filename = "a.apk"

        async def read(self, _size):
            return b"PK\x03\x04" * 1000

    async def release(job, reason):
        await asyncio.sleep(0.05)
        released.append((job, reason))

    monkeypatch.setattr(upload, "_UPLOADS_DIR", str(tmp_path))
    monkeypatch.setattr(upload.hashlib, "sha256", Slow)
    monkeypatch.setattr(upload, "_release_reserved_job", release)
    loop.set_exception_handler(lambda _loop, context: problems.append(context))
    task = asyncio.create_task(upload._receive_apk_for_job(Upload(), "job"))
    await writing.wait()
    for _ in range(3):
        task.cancel()
        await asyncio.sleep(0.01)
    with pytest.raises(asyncio.CancelledError):
        await task
    assert released == [("job", "upload cancelled")]
    assert list(tmp_path.iterdir()) == [] and problems == []
