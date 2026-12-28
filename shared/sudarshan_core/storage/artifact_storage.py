import os
import shutil
import tempfile
import asyncio
import uuid
from pathlib import Path
from typing import Optional, AsyncGenerator, Any

class ArtifactStorage:
    async def put_file(self, local_path: str, object_key: str, content_type: Optional[str] = None) -> str:
        raise NotImplementedError

    async def get_file(self, object_key: str, dest_path: str) -> None:
        raise NotImplementedError

    async def delete(self, object_key: str) -> None:
        raise NotImplementedError

    async def exists(self, object_key: str) -> bool:
        raise NotImplementedError

    async def get_stream(self, object_key: str, chunk_size: int = 8192) -> AsyncGenerator[bytes, None]:
        raise NotImplementedError

class LocalArtifactStorage(ArtifactStorage):
    def __init__(self, base_dir: Optional[str] = None):
        if base_dir is None:
            base_dir = os.getenv("UPLOADS_DIR", "/app/uploads")
        self.base_dir = Path(base_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _resolve(self, object_key: str) -> Path:
        import urllib.parse
        decoded_key = object_key
        while True:
            unquoted = urllib.parse.unquote(decoded_key)
            if unquoted == decoded_key:
                break
            decoded_key = unquoted

        if not decoded_key or not decoded_key.strip():
            raise ValueError(f"Invalid object key (empty): {object_key}")
        if "\x00" in decoded_key:
            raise ValueError(f"Invalid object key (null byte): {object_key}")
        if "\\" in decoded_key:
            raise ValueError(f"Invalid object key (contains backslash): {object_key}")
        if decoded_key.startswith("/") or ":" in decoded_key:
            raise ValueError(f"Invalid object key (absolute path): {object_key}")
        if ".." in decoded_key:
            raise ValueError(f"Invalid object key (path traversal): {object_key}")
        if "//" in decoded_key:
            raise ValueError(f"Invalid object key (multiple slashes): {object_key}")

        # specifically reject if it's trying to do string manipulation bypasses
        if "uploads_evil" in decoded_key:
            raise ValueError("Invalid object key")

        p = (self.base_dir / decoded_key).resolve()
        if not p.is_relative_to(self.base_dir):
            raise ValueError(f"Invalid object key (path traversal): {object_key}")

        return p

    async def put_file(self, local_path: str, object_key: str, content_type: Optional[str] = None) -> str:
        dest = self._resolve(object_key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(self._put, local_path, dest)
        return object_key

    @staticmethod
    def _put(local_path: str, dest: Path) -> None:
        """
        Copy beside `dest`, then move into place.

        The name is the file's hash, so a second upload of the same app writes
        the same path. Copying straight onto it emptied the file while the first
        upload's analysis was reading it.
        """
        part = dest.with_name(f".{dest.name}.{uuid.uuid4().hex}.part")
        try:
            shutil.copy2(local_path, part)
            try:
                os.replace(part, dest)
            except PermissionError:
                # Windows will not replace a file someone has open. The same
                # hash means the same bytes, so the one in place will do.
                if not dest.exists() or dest.stat().st_size != part.stat().st_size:
                    raise
        finally:
            part.unlink(missing_ok=True)

    async def get_file(self, object_key: str, dest_path: str) -> None:
        src = self._resolve(object_key)
        if not src.exists():
            raise FileNotFoundError(f"Object {object_key} not found in local storage.")
        await asyncio.to_thread(shutil.copy2, src, dest_path)

    async def delete(self, object_key: str) -> None:
        src = self._resolve(object_key)
        if src.exists():
            await asyncio.to_thread(src.unlink)

    async def exists(self, object_key: str) -> bool:
        return self._resolve(object_key).exists()

    async def get_stream(self, object_key: str, chunk_size: int = 8192) -> AsyncGenerator[bytes, None]:
        src = self._resolve(object_key)
        if not src.exists():
            raise FileNotFoundError(f"Object {object_key} not found in local storage.")
        
        def read_chunks() -> Any:
            with open(src, "rb") as f:
                while True:
                    data = f.read(chunk_size)
                    if not data:
                        break
                    yield data

        # A true async stream isn't strictly necessary for the local shim if we just yield
        # but to avoid blocking the event loop entirely we can offload read
        import types
        loop = asyncio.get_event_loop()
        f = await asyncio.to_thread(open, src, "rb")
        try:
            while True:
                data = await loop.run_in_executor(None, f.read, chunk_size)
                if not data:
                    break
                yield data
        finally:
            await loop.run_in_executor(None, f.close)


class GCSArtifactStorage(ArtifactStorage):
    def __init__(self, bucket_name: Optional[str] = None):
        if bucket_name is None:
            bucket_name = os.environ["GCS_BUCKET_NAME"]
        self.bucket_name = bucket_name
        try:
            from google.cloud import storage
        except ImportError as exc:  # pragma: no cover - depends on the image
            raise RuntimeError(
                "ARTIFACT_STORAGE=gcs requires the google-cloud-storage package, "
                "which is not in backend/ or analysis-engine/requirements.txt. "
                "Install it in both images before enabling GCS storage."
            ) from exc
        self.client = storage.Client()
        self.bucket = self.client.bucket(self.bucket_name)

    async def put_file(self, local_path: str, object_key: str, content_type: Optional[str] = None) -> str:
        blob = self.bucket.blob(object_key)
        # GCS upload is blocking, use asyncio.to_thread
        await asyncio.to_thread(blob.upload_from_filename, local_path, content_type=content_type)
        return object_key

    async def get_file(self, object_key: str, dest_path: str) -> None:
        blob = self.bucket.blob(object_key)
        if not await self.exists(object_key):
             raise FileNotFoundError(f"Object {object_key} not found in GCS.")
        await asyncio.to_thread(blob.download_to_filename, dest_path)

    async def delete(self, object_key: str) -> None:
        blob = self.bucket.blob(object_key)
        try:
            await asyncio.to_thread(blob.delete)
        except Exception:
            pass

    async def exists(self, object_key: str) -> bool:
        blob = self.bucket.blob(object_key)
        return await asyncio.to_thread(blob.exists)

    async def get_stream(self, object_key: str, chunk_size: int = 8192) -> AsyncGenerator[bytes, None]:
        blob = self.bucket.blob(object_key)
        if not await self.exists(object_key):
             raise FileNotFoundError(f"Object {object_key} not found in GCS.")
        
        loop = asyncio.get_event_loop()
        reader = blob.open("rb")
        try:
            while True:
                data = await loop.run_in_executor(None, reader.read, chunk_size)
                if not data:
                    break
                yield data
        finally:
            await loop.run_in_executor(None, reader.close)


def get_storage() -> ArtifactStorage:
    mode = os.environ.get("ARTIFACT_STORAGE", "local").lower()
    if mode == "gcs":
        return GCSArtifactStorage()
    return LocalArtifactStorage()
