#!/usr/bin/env python3
"""Refresh catalog/index.json entries and sha256 pins from local catalog files."""

import hashlib
import json
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parent.parent
path = root / "catalog" / "index.json"
plugins_root = root / "catalog" / "plugins"
catalog = json.loads(path.read_text())
previous_entries = {plugin.get("id"): plugin for plugin in catalog.get("plugins", [])}
discovered = {}
errors = []

for plugin_dir in sorted(p for p in plugins_root.iterdir() if p.is_dir() and not p.name.startswith(".")):
    manifest_path = plugin_dir / "plugin.json"
    if not manifest_path.is_file():
        continue
    try:
        manifest = json.loads(manifest_path.read_text())
    except json.JSONDecodeError as err:
        errors.append(f"{plugin_dir.name}: invalid plugin.json ({err})")
        continue
    plugin_id = manifest.get("id")
    if plugin_id != plugin_dir.name:
        errors.append(f"{plugin_dir.name}: manifest id {plugin_id!r} does not match directory")
        continue
    found = sorted(
        item.relative_to(plugin_dir).as_posix()
        for item in plugin_dir.rglob("*")
        if item.is_file() and not any(part.startswith(".") for part in item.relative_to(plugin_dir).parts)
    )
    if not found:
        errors.append(f"{plugin_id}: no package files")
        continue
    previous = previous_entries.get(plugin_id, {})
    previous_files = previous.get("files", [])
    if set(previous_files) == set(found) and len(previous_files) == len(found):
        files = previous_files
    else:
        preferred = []
        for name in ("plugin.json", manifest.get("entry")):
            if isinstance(name, str) and name in found and name not in preferred:
                preferred.append(name)
        files = preferred + [name for name in found if name not in preferred]
    plugin = dict(previous)
    plugin.update(
        {
            "id": plugin_id,
            "name": manifest.get("name", plugin_id),
            "version": manifest.get("version", "0.0.0"),
            "description": manifest.get("description", ""),
            "path": f"catalog/plugins/{plugin_id}",
            "files": files,
            "permissions": manifest.get("permissions", []),
        }
    )
    sums = {}
    for name in files:
        file_path = plugin_dir / name
        if not file_path.is_file():
            errors.append(f"{plugin_id}:{name}")
            continue
        sums[name] = hashlib.sha256(file_path.read_bytes()).hexdigest()
    plugin["sha256"] = sums
    discovered[plugin_id] = plugin

ordered = []
seen = set()
for previous in catalog.get("plugins", []):
    plugin_id = previous.get("id")
    if plugin_id in discovered:
        ordered.append(discovered[plugin_id])
        seen.add(plugin_id)
for plugin_id in sorted(discovered):
    if plugin_id not in seen:
        ordered.append(discovered[plugin_id])

if errors:
    print("catalog errors: " + ", ".join(errors), file=sys.stderr)
    sys.exit(1)
catalog["plugins"] = ordered
path.write_text(json.dumps(catalog, indent=2) + "\n")
