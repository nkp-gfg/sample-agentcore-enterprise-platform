"""Bounded YAML loading for platform.yaml, presets, manifests and the catalog.

``yaml.safe_load`` still resolves aliases, and nested ``<<: [*a, *a, ...]``
merges make PyYAML copy mapping pairs exponentially: a sub-kilobyte file can
exhaust a CI runner's memory. Every config document this repo reads is
hand-written and needs neither aliases nor more than a few kilobytes, so
refuse both before the composer can expand anything.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

MAX_YAML_BYTES = 256 * 1024


class UnsafeYAMLError(ValueError):
    """A YAML document was refused before it was fully parsed."""


class _NoAliasSafeLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):  # type: ignore[override]
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise UnsafeYAMLError(
                f"YAML alias *{event.anchor} is not allowed{event.start_mark}"
            )
        return super().compose_node(parent, index)


def load_yaml_file(path: str | Path, max_bytes: int = MAX_YAML_BYTES) -> Any:
    """``yaml.safe_load`` one file, refusing aliases and files over ``max_bytes``.

    The size limit is enforced on the bytes actually read, so a file that
    grows between a stat and the read cannot slip past it.
    """
    with open(path, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise UnsafeYAMLError(
            f"{path}: file size exceeds the {max_bytes}-byte limit for YAML config"
        )
    loader = _NoAliasSafeLoader(data)
    try:
        return loader.get_single_data()
    except UnsafeYAMLError as exc:
        raise UnsafeYAMLError(f"{path}: {exc}") from None
    finally:
        loader.dispose()
