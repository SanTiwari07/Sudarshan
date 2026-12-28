"""Loads ``sudarshan_native``, the in-process Rust kernels (``rust-engine/python``).

Callers ask for a function by name and keep their Python implementation for
hosts where the library is not built::

    _nearest = native.function("nearest_colors")
"""
from __future__ import annotations

import importlib
import importlib.util
import logging
import os
from importlib.machinery import ExtensionFileLoader
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, List, Optional

logger = logging.getLogger(__name__)

_NAME = "sudarshan_native"


def _candidates() -> List[Path]:
    checkout = Path(__file__).resolve().parents[2] / "rust-engine" / "target" / "release"
    names = (f"{_NAME}.dll", f"lib{_NAME}.so", f"lib{_NAME}.dylib")
    # The second directory is where the service images install the library.
    return [d / name for d in (checkout, Path("/usr/local/lib/sudarshan")) for name in names]


def _load() -> Optional[ModuleType]:
    # Lets the tests, and anyone checking a result, run the Python path.
    if os.getenv("SUDARSHAN_DISABLE_NATIVE", "").strip().lower() in ("1", "true"):
        return None
    try:
        return importlib.import_module(_NAME)
    except ImportError:
        pass
    for path in _candidates():
        if not path.is_file():
            continue
        try:
            loader = ExtensionFileLoader(_NAME, str(path))
            spec = importlib.util.spec_from_file_location(_NAME, path, loader=loader)
            assert spec is not None
            module = importlib.util.module_from_spec(spec)
            loader.exec_module(module)
            return module
        except (ImportError, OSError) as exc:
            logger.warning("[Native] %s could not be loaded: %s", path, exc)
    logger.info("[Native] %s is not built; using the slower Python kernels", _NAME)
    return None


_module = _load()


def available() -> bool:
    return _module is not None


def function(name: str) -> Optional[Callable[..., Any]]:
    """The Rust function called ``name``, or None when it is not available."""
    found = getattr(_module, name, None)
    if found is None and _module is not None:
        logger.warning("[Native] %s has no %s; rebuild rust-engine", _NAME, name)
    return found
