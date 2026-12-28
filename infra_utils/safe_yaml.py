"""Load YAML that a pull request can change (platform.yaml, presets, use-case
manifests, the control-library catalog) without letting it exhaust memory.

``yaml.safe_load`` still resolves aliases: the composer hands back the anchored
node and merge keys (``<<: *a``) are copied on every use, so a sub-kilobyte
document can expand to hundreds of megabytes before any schema check runs.
None of the platform's YAML needs anchors, so aliases are refused outright, and
the file size is capped before the parser sees a byte.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from yaml.composer import ComposerError
from yaml.events import AliasEvent

MAX_YAML_BYTES = 64 * 1024


class YamlTooLargeError(ValueError):
    """The file is over MAX_YAML_BYTES and was not parsed."""


class _NoAliasSafeLoader(yaml.SafeLoader):
    # SafeLoader.ignore_aliases only affects dumping; the alias has to be
    # refused where the composer would otherwise return the anchored node.
    def compose_node(self, parent, index):
        if self.check_event(AliasEvent):
            event = self.peek_event()
            raise ComposerError(
                None,
                None,
                f"YAML aliases are not allowed (found *{event.anchor})",
                event.start_mark,
            )
        return super().compose_node(parent, index)


def load_yaml_file(path: str | Path, max_bytes: int = MAX_YAML_BYTES) -> Any:
    """Parse one YAML document from ``path`` with aliases refused and the
    file size capped. Raises YamlTooLargeError before parsing an oversized
    file and yaml.YAMLError for an alias."""
    path = Path(path)
    with path.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise YamlTooLargeError(
            f"{path}: larger than {max_bytes} bytes; refusing to parse it"
        )
    return yaml.load(data, Loader=_NoAliasSafeLoader)
