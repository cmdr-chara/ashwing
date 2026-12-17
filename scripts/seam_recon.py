#!/usr/bin/env python3
"""Seam reconnaissance for Discord Phoenix desktop binaries.

Extracts ASCII and UTF-16LE strings from a PE binary, maps them to RVAs via
the section table, and groups candidate hook anchors by category. Pure
stdlib; read-only; prints a report to stdout.

Usage: python scripts/seam_recon.py <binary> [--min-len 6] [--category NAME]
"""

import re
import struct
import sys
from dataclasses import dataclass, field

MIN_LEN_DEFAULT = 6

# Candidate landmark strings grouped by the seam they may locate. Patterns are
# matched case-insensitively against extracted strings (substring or regex).
CATEGORIES: dict[str, list[str]] = {
    "composer-send": [
        r"sendMessage", r"send_message", r"onSend", r"submitMessage",
        r"pendingReply", r"MessageActions", r"sendBotMessage",
        r"/channels/[^\"]+/messages", r"failed to send", r"message too long",
    ],
    "slash-commands": [
        r"BuiltInTextCommand", r"ApplicationCommand", r"slash.?command",
        r"CHAT_INPUT", r"command_name", r"registerCommand", r"AutocompleteOptions",
    ],
    "gateway-send": [
        r"OP_HEARTBEAT", r"GATEWAY", r"opcode", r"websocket",
        r"VOICE_STATE_UPDATE", r"TYPING_START", r"requestGuildMembers",
        r"GUILD_MEMBERS_REQUEST", r"RESUME", r"IDENTIFY",
    ],
    "gateway-events": [
        r"MESSAGE_CREATE", r"MESSAGE_UPDATE", r"MESSAGE_DELETE",
        r"READY\b", r"GUILD_CREATE", r"PRESENCE_UPDATE", r"TYPING_START",
    ],
    "emoji-sticker-picker": [
        r"EmojiPicker", r"StickerPicker", r"emoji_picker", r"nitro.*emoji",
        r"locked.*emoji", r"sendSticker", r"sticker_picker",
    ],
    "http-pipeline": [
        r"/api/v\d+", r"api\.discord", r"x-super-properties",
        r"authorization", r"fetchWithQoS", r"http/jake", r"Interceptor",
        r"rate.?limit", r"429",
    ],
    "view-tree": [
        r"ViewKind", r"viewKind", r"mana", r"gpui", r"element",
        r"renderMessage", r"MessageItem", r"ChannelTextArea",
        r"userSettings", r"UserSettings",
    ],
    "context-menu": [
        r"ContextMenu", r"context_menu", r"MessageContextMenu",
        r"addReaction", r"pinMessage", r"copyMessageLink",
    ],
    "flux-dispatch": [
        r"Dispatcher", r"dispatch", r"actionHandler", r"_subscriptions",
        r"dispatchToken", r"waitFor", r"FluxStore", r"emitChange",
    ],
    "storage-cache": [
        r"cache\.sqlite", r"sqlite", r"localStorage", r"IndexedDB",
        r"persistentStore",
    ],
}


@dataclass
class Section:
    name: str
    vaddr: int
    vsize: int
    raw_off: int
    raw_size: int


@dataclass
class StringHit:
    offset: int
    rva: int | None
    value: str
    wide: bool = False
    categories: list[str] = field(default_factory=list)


def parse_sections(data: bytes) -> list[Section]:
    if data[:2] != b"MZ":
        return []
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return []
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    out = []
    for i in range(num_sections):
        base = sec_off + i * 40
        if base + 40 > len(data):
            break
        name = data[base:base + 8].rstrip(b"\x00").decode("latin1", "replace")
        vsize, vaddr, raw_size, raw_off = struct.unpack_from(
            "<IIII", data, base + 8)
        out.append(Section(name, vaddr, vsize, raw_off, raw_size))
    return out


def offset_to_rva(sections: list[Section], off: int) -> int | None:
    for s in sections:
        if s.raw_off <= off < s.raw_off + s.raw_size:
            return s.vaddr + (off - s.raw_off)
    return None


def extract_ascii(data: bytes, min_len: int) -> list[tuple[int, str]]:
    pat = rb"[\x20-\x7e]{%d,}" % min_len
    return [(m.start(), m.group().decode("ascii")) for m in re.finditer(pat, data)]


def extract_utf16(data: bytes, min_len: int) -> list[tuple[int, str]]:
    pat = rb"(?:[\x20-\x7e]\x00){%d,}" % min_len
    return [
        (m.start(), m.group()[::2].decode("ascii")) for m in re.finditer(pat, data)
    ]


def classify(value: str) -> list[str]:
    hits = []
    for name, patterns in CATEGORIES.items():
        for pat in patterns:
            if re.search(pat, value, re.IGNORECASE):
                hits.append(name)
                break
    return hits


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    min_len = MIN_LEN_DEFAULT
    only = None
    it = iter(sys.argv[2:])
    for a in it:
        if a == "--min-len":
            min_len = int(next(it))
        elif a == "--category":
            only = next(it)

    with open(path, "rb") as f:
        data = f.read()
    print(f"# {path}: {len(data):,} bytes")

    sections = parse_sections(data)
    if sections:
        print("sections: " + ", ".join(
            f"{s.name}@raw 0x{s.raw_off:x}+0x{s.raw_size:x} -> rva 0x{s.vaddr:x}"
            for s in sections))
    else:
        print("not a PE binary or no sections; offsets reported without RVA")

    seen: dict[str, StringHit] = {}
    for off, s in extract_ascii(data, min_len):
        cats = classify(s)
        if not cats:
            continue
        if only and only not in cats:
            continue
        hit = seen.get(s)
        if hit is None:
            hit = StringHit(off, offset_to_rva(sections, off), s)
            seen[s] = hit
        hit.categories = sorted(set(hit.categories) | set(cats))
    for off, s in extract_utf16(data, min_len):
        cats = classify(s)
        if not cats:
            continue
        if only and only not in cats:
            continue
        key = s
        hit = seen.get(key)
        if hit is None:
            hit = StringHit(off, offset_to_rva(sections, off), s, wide=True)
            seen[key] = hit
        hit.categories = sorted(set(hit.categories) | set(cats))

    # Duplicate frequency per string matters: unique strings are anchors.
    freq: dict[str, int] = {}
    for off, s in extract_ascii(data, min_len):
        if s in seen:
            freq[s] = freq.get(s, 0) + 1

    by_cat: dict[str, list[StringHit]] = {}
    for hit in seen.values():
        for c in hit.categories:
            by_cat.setdefault(c, []).append(hit)

    for cat in (CATEGORIES if not only else [only]):
        hits = sorted(by_cat.get(cat, []), key=lambda h: h.offset)
        if not hits:
            continue
        print(f"\n## {cat} ({len(hits)} unique strings)")
        for h in hits[:80]:
            rva = f"rva 0x{h.rva:x}" if h.rva is not None else "no-rva"
            w = " wide" if h.wide else ""
            n = freq.get(h.value, 1)
            uniq = " UNIQUE" if n == 1 else f" x{n}"
            short = h.value[:140]
            print(f"  off 0x{h.offset:08x} {rva}{w}{uniq} | {short}")
        if len(hits) > 80:
            print(f"  ... {len(hits) - 80} more")
    return 0


if __name__ == "__main__":
    sys.exit(main())
