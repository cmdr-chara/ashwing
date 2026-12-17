//! Gateway event registry discovery and handler ABI for Discord Phoenix.
//!
//! Phoenix keeps a static registry of `{name_ptr, name_len, handler}` records
//! in contiguous 24-byte slices. The dispatcher reads the handler pointer from
//! the record on every dispatch, so swapping the pointer in memory hooks the
//! event without patching code.

use std::ffi::c_void;

pub const ENTRY_STRIDE: usize = 24;
pub const HANDLER_FIELD: usize = 16;
pub const MAX_NAME: usize = 64;

#[cfg(any(
    target_os = "windows",
    target_os = "macos",
    all(target_os = "linux", target_arch = "x86_64")
))]
pub const REST_WORDS: usize = 4;
#[cfg(not(any(
    target_os = "windows",
    target_os = "macos",
    all(target_os = "linux", target_arch = "x86_64")
)))]
pub const REST_WORDS: usize = 0;

#[cfg(any(
    target_os = "windows",
    target_os = "macos",
    all(target_os = "linux", target_arch = "x86_64")
))]
pub const RESULT_WORDS: usize = 12;
#[cfg(not(any(
    target_os = "windows",
    target_os = "macos",
    all(target_os = "linux", target_arch = "x86_64")
)))]
pub const RESULT_WORDS: usize = 4;

const OK_TAG: u64 = u64::MAX - 1;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct RawStr {
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GatewayEvent {
    pub name: RawStr,
    pub data: RawStr,
    pub rest: [u64; REST_WORDS],
}

/// The Rust `Result` a handler returns through a hidden pointer: 96 bytes on
/// desktop x86_64 with `Ok` niche `0xffff_ffff_ffff_fffe`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HandlerResult(pub [u64; RESULT_WORDS]);

impl HandlerResult {
    pub const OK: Self = {
        let mut words = [0; RESULT_WORDS];
        words[0] = OK_TAG;
        Self(words)
    };

    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.0[0] == OK_TAG
    }
}

pub type GatewayHandler =
    unsafe extern "C" fn(*mut c_void, *const GatewayEvent, *mut c_void) -> HandlerResult;

#[derive(Clone, Debug)]
pub struct RegistryEntry {
    pub name: String,
    /// Address of the entry's handler field in the target address space.
    pub handler_slot: usize,
    /// Original handler address.
    pub handler: usize,
}

/// Memory the walk reads. Implemented over process memory by the loader and
/// over byte buffers in tests.
pub trait Mem {
    fn read_usize(&self, addr: usize) -> Option<usize>;
    fn read(&self, addr: usize, len: usize) -> Option<Vec<u8>>;
    fn is_text(&self, addr: usize) -> bool;
    /// Every aligned position in the target memory whose value is `ptr`.
    fn pointers_to(&self, ptr: usize) -> Vec<usize>;
    /// Positions of `bytes` in the target memory.
    fn find_bytes(&self, bytes: &[u8]) -> Vec<usize>;
    /// Readable regions that may contain static registry entries.
    fn scan_regions(&self) -> Vec<(usize, &[u8])> {
        Vec::new()
    }

    /// Platform-specific validation that an executable address starts a gateway
    /// handler. The default accepts every text address; process-memory backends
    /// can reject lookalike table entries here.
    fn valid_handler(&self, _addr: usize) -> bool {
        true
    }
}

fn valid_name(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

pub fn read_entry<M: Mem + ?Sized>(mem: &M, slot: usize) -> Option<RegistryEntry> {
    let name_ptr = mem.read_usize(slot)?;
    let len = mem.read_usize(slot + 8)?;
    let handler = mem.read_usize(slot + HANDLER_FIELD)?;
    if !(1..=MAX_NAME).contains(&len) || !mem.is_text(handler) || !mem.valid_handler(handler) {
        return None;
    }
    let bytes = mem.read(name_ptr, len)?;
    if !valid_name(&bytes) {
        return None;
    }
    Some(RegistryEntry {
        name: String::from_utf8(bytes).ok()?,
        handler_slot: slot + HANDLER_FIELD,
        handler,
    })
}

/// Walks the contiguous `{name_ptr, len, handler}` slice containing `slot`.
pub fn walk_slice<M: Mem + ?Sized>(mem: &M, slot: usize) -> Vec<RegistryEntry> {
    let mut first = slot;
    while let Some(prev) = first.checked_sub(ENTRY_STRIDE) {
        if read_entry(mem, prev).is_some() {
            first = prev;
        } else {
            break;
        }
    }
    let mut out = Vec::new();
    let mut cur = first;
    while let Some(entry) = read_entry(mem, cur) {
        out.push(entry);
        cur += ENTRY_STRIDE;
    }
    out
}

/// Seeds for the slices the registry is built from. `MESSAGE_CREATE` sits in
/// the main slice; `READY_SUPPLEMENTAL` in the session/domain slice.
const SEEDS: &[&str] = &["MESSAGE_CREATE", "READY_SUPPLEMENTAL"];

fn known_gateway_event(name: &str) -> bool {
    matches!(
        name,
        "READY"
            | "READY_SUPPLEMENTAL"
            | "RESUMED"
            | "APPLICATION_COMMAND_PERMISSIONS_UPDATE"
            | "AUTO_MODERATION_ACTION_EXECUTION"
            | "AUTO_MODERATION_RULE_CREATE"
            | "AUTO_MODERATION_RULE_DELETE"
            | "AUTO_MODERATION_RULE_UPDATE"
            | "CHANNEL_CREATE"
            | "CHANNEL_DELETE"
            | "CHANNEL_PINS_UPDATE"
            | "CHANNEL_RECIPIENT_ADD"
            | "CHANNEL_RECIPIENT_REMOVE"
            | "CHANNEL_UPDATE"
            | "CONNECTIONS_SYNC"
            | "ENTITLEMENT_CREATE"
            | "ENTITLEMENT_DELETE"
            | "ENTITLEMENT_UPDATE"
            | "GUILD_APPLICATION_COMMAND_INDEX_UPDATE"
            | "GUILD_AUDIT_LOG_ENTRY_CREATE"
            | "GUILD_BAN_ADD"
            | "GUILD_BAN_REMOVE"
            | "GUILD_CREATE"
            | "GUILD_DELETE"
            | "GUILD_EMOJIS_UPDATE"
            | "GUILD_INTEGRATIONS_UPDATE"
            | "GUILD_MEMBERS_CHUNK"
            | "GUILD_MEMBER_ADD"
            | "GUILD_MEMBER_REMOVE"
            | "GUILD_MEMBER_UPDATE"
            | "GUILD_ROLE_CREATE"
            | "GUILD_ROLE_DELETE"
            | "GUILD_ROLE_UPDATE"
            | "GUILD_SCHEDULED_EVENT_CREATE"
            | "GUILD_SCHEDULED_EVENT_DELETE"
            | "GUILD_SCHEDULED_EVENT_UPDATE"
            | "GUILD_SCHEDULED_EVENT_USER_ADD"
            | "GUILD_SCHEDULED_EVENT_USER_REMOVE"
            | "GUILD_STICKERS_UPDATE"
            | "GUILD_UPDATE"
            | "INTEGRATION_CREATE"
            | "INTEGRATION_DELETE"
            | "INTEGRATION_UPDATE"
            | "INTERACTION_CREATE"
            | "INVITE_CREATE"
            | "INVITE_DELETE"
            | "MESSAGE_ACK"
            | "MESSAGE_CREATE"
            | "MESSAGE_DELETE"
            | "MESSAGE_DELETE_BULK"
            | "MESSAGE_REACTION_ADD"
            | "MESSAGE_REACTION_REMOVE"
            | "MESSAGE_REACTION_REMOVE_ALL"
            | "MESSAGE_REACTION_REMOVE_EMOJI"
            | "MESSAGE_UPDATE"
            | "PRESENCE_UPDATE"
            | "RELATIONSHIP_ADD"
            | "RELATIONSHIP_REMOVE"
            | "RELATIONSHIP_UPDATE"
            | "SESSIONS_REPLACE"
            | "STAGE_INSTANCE_CREATE"
            | "STAGE_INSTANCE_DELETE"
            | "STAGE_INSTANCE_UPDATE"
            | "THREAD_CREATE"
            | "THREAD_DELETE"
            | "THREAD_LIST_SYNC"
            | "THREAD_MEMBERS_UPDATE"
            | "THREAD_MEMBER_UPDATE"
            | "THREAD_UPDATE"
            | "TYPING_START"
            | "USER_SETTINGS_UPDATE"
            | "USER_UPDATE"
            | "VOICE_SERVER_UPDATE"
            | "VOICE_STATE_UPDATE"
            | "WEBHOOKS_UPDATE"
    )
}

fn read_qword(bytes: &[u8], off: usize) -> Option<usize> {
    Some(usize::from_le_bytes(
        bytes.get(off..off + 8)?.try_into().ok()?,
    ))
}

/// Scans aligned memory for standalone or reordered registry entries. Newer
/// Phoenix builds do not always keep one contiguous static slice per domain:
/// the same `{name_ptr, len, handler}` shape is still present, but each entry
/// can be emitted as an independent static. Candidate names are restricted to
/// documented/public gateway event names before any memory is patched.
pub fn scan_registry_entries<M: Mem + ?Sized>(mem: &M) -> Vec<RegistryEntry> {
    let mut out = Vec::new();
    for (base, bytes) in mem.scan_regions() {
        if bytes.len() < ENTRY_STRIDE {
            continue;
        }
        for off in (0..=bytes.len() - ENTRY_STRIDE).step_by(8) {
            let Some(name_ptr) = read_qword(bytes, off) else {
                continue;
            };
            let Some(len) = read_qword(bytes, off + 8) else {
                continue;
            };
            let Some(handler) = read_qword(bytes, off + HANDLER_FIELD) else {
                continue;
            };
            if !(1..=MAX_NAME).contains(&len)
                || !mem.is_text(handler)
                || !mem.valid_handler(handler)
            {
                continue;
            }
            let Some(name_bytes) = mem.read(name_ptr, len) else {
                continue;
            };
            if !valid_name(&name_bytes) {
                continue;
            }
            let Ok(name) = String::from_utf8(name_bytes) else {
                continue;
            };
            if !known_gateway_event(&name) {
                continue;
            }
            let slot = base + off;
            if !out.iter().any(|entry: &RegistryEntry| {
                entry.handler_slot == slot + HANDLER_FIELD || entry.name == name
            }) {
                out.push(RegistryEntry {
                    name,
                    handler_slot: slot + HANDLER_FIELD,
                    handler,
                });
            }
        }
    }
    out
}

/// Locates every gateway event slice in the target by seeding the walk from
/// well-known events. Returns entries deduplicated by name.
pub fn locate_registry<M: Mem + ?Sized>(mem: &M) -> Vec<RegistryEntry> {
    let mut out: Vec<RegistryEntry> = scan_registry_entries(mem);
    for seed in SEEDS {
        let mut slots = Vec::new();
        for pos in mem.find_bytes(seed.as_bytes()) {
            for slot in mem.pointers_to(pos) {
                if mem.read_usize(slot + 8) == Some(seed.len()) && read_entry(mem, slot).is_some() {
                    slots.push(slot);
                }
            }
            if !slots.is_empty() {
                break;
            }
        }
        slots.sort_unstable();
        slots.dedup();
        for slot in slots {
            for entry in walk_slice(mem, slot) {
                // The contiguous slices also carry Phoenix-internal events whose
                // callbacks do not use the gateway event ABI. Hooking those
                // corrupts unrelated UI actions, so the walk is limited to the
                // documented gateway surface just like the standalone scan.
                if known_gateway_event(&entry.name) && !out.iter().any(|e| e.name == entry.name) {
                    out.push(entry);
                }
            }
        }
    }
    out
}

/// A byte-region backed [`Mem`]: used by tests and offline scanning.
pub struct SliceMem<'a> {
    pub base: usize,
    pub bytes: &'a [u8],
    pub text_lo: usize,
    pub text_hi: usize,
}

impl SliceMem<'_> {
    fn offset(&self, addr: usize, len: usize) -> Option<usize> {
        let off = addr.checked_sub(self.base)?;
        if off + len <= self.bytes.len() {
            Some(off)
        } else {
            None
        }
    }
}

impl Mem for SliceMem<'_> {
    fn read_usize(&self, addr: usize) -> Option<usize> {
        let off = self.offset(addr, 8)?;
        Some(usize::from_le_bytes(
            self.bytes[off..off + 8].try_into().ok()?,
        ))
    }

    fn read(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        let off = self.offset(addr, len)?;
        Some(self.bytes[off..off + len].to_vec())
    }

    fn is_text(&self, addr: usize) -> bool {
        (self.text_lo..self.text_hi).contains(&addr)
    }

    fn pointers_to(&self, ptr: usize) -> Vec<usize> {
        let needle = ptr.to_le_bytes();
        self.bytes
            .windows(8)
            .enumerate()
            .filter_map(|(i, w)| (w == needle).then_some(self.base + i))
            .collect()
    }

    fn find_bytes(&self, bytes: &[u8]) -> Vec<usize> {
        if bytes.is_empty() || bytes.len() > self.bytes.len() {
            return Vec::new();
        }
        self.bytes
            .windows(bytes.len())
            .enumerate()
            .filter_map(|(i, w)| (w == bytes).then_some(self.base + i))
            .collect()
    }

    fn scan_regions(&self) -> Vec<(usize, &[u8])> {
        vec![(self.base, self.bytes)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: usize = 0x1000;
    const TEXT_LO: usize = 0x400000;
    const TEXT_HI: usize = 0x500000;

    fn put_str(bytes: &mut [u8], off: usize, s: &str) {
        bytes[off..off + s.len()].copy_from_slice(s.as_bytes());
    }

    fn put_entry(bytes: &mut [u8], slot: usize, name_off: usize, len: usize, handler: usize) {
        bytes[slot..slot + 8].copy_from_slice(&(BASE + name_off).to_le_bytes());
        bytes[slot + 8..slot + 16].copy_from_slice(&len.to_le_bytes());
        bytes[slot + 16..slot + 24].copy_from_slice(&(TEXT_LO + handler).to_le_bytes());
    }

    fn fixture() -> (Vec<u8>, SliceMem<'static>) {
        let mut bytes = vec![0u8; 0x2000];
        // strings at 0x100, 0x200, 0x300
        put_str(&mut bytes, 0x100, "MESSAGE_CREATE");
        put_str(&mut bytes, 0x200, "TYPING_START");
        put_str(&mut bytes, 0x300, "READY_SUPPLEMENTAL");
        put_str(&mut bytes, 0x380, "USER_UPDATE");
        // main slice at 0x800, entries stride 24: MESSAGE_CREATE then TYPING_START
        put_entry(&mut bytes, 0x800, 0x100, 14, 0x100);
        put_entry(&mut bytes, 0x818, 0x200, 12, 0x200);
        // domain slice at 0x900: READY_SUPPLEMENTAL
        put_entry(&mut bytes, 0x900, 0x300, 18, 0x300);
        // standalone entry outside either contiguous slice
        put_entry(&mut bytes, 0xb00, 0x380, 11, 0x400);
        let leaked: &'static [u8] = Box::leak(bytes.clone().into_boxed_slice());
        (
            bytes,
            SliceMem {
                base: BASE,
                bytes: leaked,
                text_lo: TEXT_LO,
                text_hi: TEXT_HI,
            },
        )
    }

    #[test]
    fn reads_entry() {
        let (_b, mem) = fixture();
        let entry = read_entry(&mem, BASE + 0x800).expect("entry");
        assert_eq!(entry.name, "MESSAGE_CREATE");
        assert_eq!(entry.handler_slot, BASE + 0x800 + 16);
        assert_eq!(entry.handler, TEXT_LO + 0x100);
    }

    #[test]
    fn walks_contiguous_slice() {
        let (_b, mem) = fixture();
        let entries = walk_slice(&mem, BASE + 0x800);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].name, "TYPING_START");
    }

    #[test]
    fn locates_full_registry() {
        let (_b, mem) = fixture();
        let entries = locate_registry(&mem);
        assert_eq!(entries.len(), 4);
        assert!(entries.iter().any(|e| e.name == "READY_SUPPLEMENTAL"));
        assert!(entries.iter().any(|e| e.name == "USER_UPDATE"));
    }

    #[test]
    fn scans_standalone_entries() {
        let (_b, mem) = fixture();
        let entries = scan_registry_entries(&mem);
        assert!(entries.iter().any(|e| e.name == "USER_UPDATE"));
        assert!(entries.iter().all(|e| e.name != "__TEXT"));
    }

    #[test]
    fn rejects_invalid_entries() {
        let (_b, mem) = fixture();
        assert!(read_entry(&mem, BASE + 0x400).is_none());
    }

    #[test]
    fn handler_result_ok_tag() {
        assert!(HandlerResult::OK.is_ok());
        assert_eq!(size_of::<HandlerResult>(), RESULT_WORDS * 8);
    }
}
