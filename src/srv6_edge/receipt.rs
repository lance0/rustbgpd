//! Linux exposes the SID's output device and VRF table, but resolves
//! End.DT to a VRF ifindex at creation. Persist both indices before the
//! exclusive add so a replacement VRF cannot inherit a stale binding.

use std::fs::File;
use std::net::Ipv6Addr;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::Arc;

use nix::errno::Errno;
use nix::fcntl::{AtFlags, Flock, FlockArg, OFlag, openat};
use nix::sys::stat::{Mode, fstatat};
use nix::unistd::{UnlinkatFlags, geteuid, unlinkat};
use rustbgpd_evpn_linux::linux::srv6::{Behavior, Route};

use super::SID_METRIC;
use crate::PinnedRuntimeStateDirectory;
use crate::evpn_core_isolation::receipt::HostIdentity;

mod orphans;
pub(super) use orphans::{EncapCleanup, Orphans, drain_unbound};
/// Cleanup found nothing more to do, but some ownership is not proven.
pub(super) const RETAINED: &str = "ownership evidence retained";
// The OPEN must be conservative before cleanup reads or validates a single
// receipt. Names alone count, even for stale boots or unreadable records.
pub(super) fn may_have_records(directory: &PinnedRuntimeStateDirectory) -> bool {
    let Ok(mut entries) = open_entries(directory) else {
        return true;
    };
    entries.iter().any(|entry| {
        let Ok(entry) = entry else { return true };
        let name = entry.file_name().to_bytes();
        name.starts_with(b"srv6-v1-") || name.starts_with(b"srv6-encap-v1-")
    })
}

fn open_entries(directory: &PinnedRuntimeStateDirectory) -> Result<nix::dir::Dir, String> {
    nix::dir::Dir::openat(
        &directory.file,
        ".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| format!("open SRv6 receipt directory: {error}"))
}

pub(super) struct Receipts {
    directory: Arc<PinnedRuntimeStateDirectory>,
    host: HostIdentity,
}

pub(super) struct Claim {
    pub guard: crate::kernel_route_notify::absence::Retry,
    pub route: Route,
    pub vrf_index: u32,
    name: String,
    lock: Flock<File>,
}

impl Receipts {
    pub fn new(directory: Arc<PinnedRuntimeStateDirectory>) -> Result<Self, String> {
        Ok(Self {
            directory,
            host: HostIdentity::current()?,
        })
    }

    pub(super) fn host_identity(&self) -> &HostIdentity {
        &self.host
    }

    pub(super) fn directory(&self) -> &Arc<PinnedRuntimeStateDirectory> {
        &self.directory
    }

    pub(super) fn sid_name(&self, sid: Ipv6Addr, behavior: Behavior, table: u32) -> String {
        format!(
            "srv6-v1-{}-{}-{}-{sid}-{behavior:?}-{table}-{SID_METRIC}",
            self.host.boot_id, self.host.netns.dev, self.host.netns.ino
        )
    }

    pub(super) fn encap_name(&self, table: u32) -> String {
        format!(
            "srv6-encap-v1-{}-{}-{}-{table}",
            self.host.boot_id, self.host.netns.dev, self.host.netns.ino
        )
    }

    #[cfg(test)]
    pub(super) fn with_host(&self, host: HostIdentity) -> Self {
        Self {
            directory: self.directory.clone(),
            host,
        }
    }

    pub fn open(
        &self,
        sid: Ipv6Addr,
        behavior: Behavior,
        table: u32,
        create: Option<(u32, u32)>,
    ) -> Result<Option<Claim>, String> {
        let name = self.sid_name(sid, behavior, table);
        let mut flags = OFlag::O_RDWR | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
        if create.is_some() {
            flags |= OFlag::O_CREAT | OFlag::O_EXCL;
        }
        let file = match openat(
            &self.directory.file,
            name.as_str(),
            flags,
            Mode::S_IRUSR | Mode::S_IWUSR,
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::ENOENT) if create.is_none() => return Ok(None),
            Err(e) => return Err(format!("SID {sid}: ownership receipt unavailable: {e}")),
        };
        let lock = Flock::lock(file, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, e)| format!("SID {sid}: ownership lock: {e}"))?;
        let meta = lock.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file()
            || meta.uid() != geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
            || (create.is_none() && meta.len() > 8)
        {
            return Err(format!("SID {sid}: invalid ownership receipt"));
        }
        if create.is_none() && meta.len() < 8 {
            // The add follows a complete, synced write, and nothing shortens
            // the file later. An incomplete record never authorized an add.
            tracing::warn!(%sid, table, "removing an incomplete SRv6 SID receipt");
            self.unlink(&name)?;
            return Ok(None);
        }
        let (index, vrf_index) = if let Some((index, vrf_index)) = create {
            if let Err(e) = lock
                .write_all_at(&indices(index, vrf_index), 0)
                .and_then(|()| lock.sync_all())
                .and_then(|()| self.directory.file.sync_all())
            {
                // No add was sent. A name left by a failed unlink is handled
                // like one from a crash at this point.
                let _ = self.unlink(&name);
                return Err(format!("persist SID {sid} receipt: {e}"));
            }
            (index, vrf_index)
        } else {
            let mut value = [0; 8];
            lock.read_exact_at(&mut value, 0)
                .map_err(|e| e.to_string())?;
            (
                u32::from_be_bytes(value[..4].try_into().expect("four bytes")),
                u32::from_be_bytes(value[4..].try_into().expect("four bytes")),
            )
        };
        let route = Route::local(sid, behavior, table, index, SID_METRIC);
        let claim = Claim {
            guard: crate::kernel_route_notify::absence::Retry::default(),
            route,
            vrf_index,
            name,
            lock,
        };
        claim.verify(self)?;
        Ok(Some(claim))
    }

    pub fn forget(&self, claim: &Claim) -> Result<(), String> {
        claim.verify(self)?;
        self.unlink(&claim.name)
    }

    fn unlink(&self, name: &str) -> Result<(), String> {
        unlinkat(&self.directory.file, name, UnlinkatFlags::NoRemoveDir)
            .map_err(|e| format!("remove SID receipt: {e}"))?;
        self.directory
            .file
            .sync_all()
            .map_err(|e| format!("sync SID receipt removal: {e}"))
    }
}

fn indices(index: u32, vrf_index: u32) -> [u8; 8] {
    (u64::from(index) << 32 | u64::from(vrf_index)).to_be_bytes()
}

impl Claim {
    pub fn verify(&self, receipts: &Receipts) -> Result<(), String> {
        let Route::Local { ifindex, .. } = self.route else {
            unreachable!("only local SIDs have receipts")
        };
        let meta = self.lock.metadata().map_err(|e| e.to_string())?;
        let path = fstatat(
            &receipts.directory.file,
            self.name.as_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(|e| format!("check SID receipt: {e}"))?;
        let mut value = [0; 8];
        self.lock
            .read_exact_at(&mut value, 0)
            .map_err(|e| e.to_string())?;
        if path.st_ino != meta.ino()
            || path.st_dev != meta.dev()
            || meta.nlink() != 1
            || meta.len() != 8
            || meta.uid() != geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || value != indices(ifindex, self.vrf_index)
            || ifindex == 0
            || self.vrf_index == 0
        {
            return Err("SID ownership receipt changed".into());
        }
        Ok(())
    }
}

// Each table has one locked extent of reusable exact-route fingerprints.
// A page of reservations is durable before the first exclusive add. Clearing
// follows the delete ACK. A short/torn slot can never authorize a different
// row: recovery only recognizes the digest of an actual, canonical kernel row.
pub(super) struct EncapBook {
    table: u32,
    name: String,
    file: Flock<File>,
    end: u64,
    free: Vec<u64>,
    vrf_index: u32,
    /// A disk that needs this long for a sync.
    #[cfg(test)]
    pub slow: std::time::Duration,
}

const SLOT: u64 = 32;
type Stamp = [u8; 32];

fn stamp(route: Route, vrf_index: u32) -> Stamp {
    use rustbgpd_evpn_linux::linux::srv6::Mode as TunnelMode;
    use sha2::{Digest, Sha256};
    let Route::Encap {
        prefix,
        len,
        table,
        sid,
        mode,
        ifindex,
        metric,
    } = route
    else {
        unreachable!("only encap rows have slots")
    };
    let mut hash = Sha256::new();
    match prefix {
        std::net::IpAddr::V4(addr) => hash.update(addr.octets()),
        std::net::IpAddr::V6(addr) => hash.update(addr.octets()),
    }
    hash.update([len, u8::from(mode == TunnelMode::EncapRed)]);
    hash.update(sid.octets());
    for value in [table, ifindex, vrf_index, metric] {
        hash.update(value.to_be_bytes());
    }
    hash.finalize().into()
}

impl EncapBook {
    fn open_with(
        receipts: &Receipts,
        table: u32,
        vrf_index: u32,
        create: bool,
    ) -> Result<Option<Self>, String> {
        let name = receipts.encap_name(table);
        let mut flags = OFlag::O_RDWR | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
        if create {
            flags |= OFlag::O_CREAT;
        }
        let fd = match openat(
            &receipts.directory.file,
            name.as_str(),
            flags,
            Mode::S_IRUSR | Mode::S_IWUSR,
        ) {
            Ok(fd) => fd,
            Err(Errno::ENOENT) if !create => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let file = Flock::lock(File::from(fd), FlockArg::LockExclusiveNonblock)
            .map_err(|(_, e)| e.to_string())?;
        let length = file.metadata().map_err(|e| e.to_string())?.len();
        let book = Self {
            table,
            name,
            file,
            end: length / SLOT,
            free: Vec::new(),
            vrf_index,
            #[cfg(test)]
            slow: std::time::Duration::ZERO,
        };
        book.verify(receipts)?;
        if length % SLOT != 0 {
            book.file
                .set_len(book.end * SLOT)
                .map_err(|e| e.to_string())?;
        }
        receipts
            .directory
            .file
            .sync_all()
            .map_err(|e| e.to_string())?;
        Ok(Some(book))
    }

    pub fn open(receipts: &Receipts, table: u32, vrf_index: u32) -> Result<Self, String> {
        Self::open_with(receipts, table, vrf_index, true)?
            .ok_or_else(|| "SRv6 encap receipt was not created".to_string())
    }

    pub fn open_existing(
        receipts: &Receipts,
        table: u32,
        vrf_index: u32,
    ) -> Result<Option<Self>, String> {
        Self::open_with(receipts, table, vrf_index, false)
    }

    pub fn verify(&self, receipts: &Receipts) -> Result<(), String> {
        let meta = self.file.metadata().map_err(|e| e.to_string())?;
        let path = fstatat(
            &receipts.directory.file,
            self.name.as_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(|e| e.to_string())?;
        if !meta.is_file()
            || meta.uid() != geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
            || path.st_dev != meta.dev()
            || path.st_ino != meta.ino()
            || meta.len() / SLOT != self.end
        {
            return Err("invalid SRv6 encap receipt".into());
        }
        Ok(())
    }

    pub fn forget(&self, receipts: &Receipts) -> Result<(), String> {
        self.verify(receipts)?;
        unlinkat(
            &receipts.directory.file,
            self.name.as_str(),
            UnlinkatFlags::NoRemoveDir,
        )
        .map_err(|e| format!("remove SRv6 encap receipt: {e}"))?;
        receipts
            .directory
            .file
            .sync_all()
            .map_err(|e| format!("sync SRv6 encap receipt removal: {e}"))
    }

    pub fn has_slots(&self) -> bool {
        self.end != 0
    }

    pub async fn recover(
        &mut self,
        rows: impl IntoIterator<Item = Route>,
        ambiguous: bool,
        kernel: &mut impl EncapCleanup,
    ) -> Result<Vec<(Route, u64)>, String> {
        let mut pending = std::collections::HashMap::new();
        let mut guard = crate::kernel_route_notify::absence::Retry::default();
        let mut page = [0; 8192];
        let mut i = 0;
        while i < self.end {
            let len = usize::try_from((self.end - i).min(256) * SLOT).expect("receipt page");
            self.file
                .read_exact_at(&mut page[..len], i * SLOT)
                .map_err(|e| e.to_string())?;
            for slot in page[..len].as_chunks::<32>().0 {
                if *slot == [0; 32] {
                    self.free.push(i);
                } else if let Some(duplicate) = pending.insert(*slot, i)
                    && !ambiguous
                {
                    // One live reservation still backs this exact shape.
                    self.release(duplicate)?;
                }
                i += 1;
            }
            tokio::task::yield_now().await;
        }
        let mut owned = Vec::new();
        let index = self.vrf_index;
        let mut observe = |row| {
            if let Some(slot) = pending.remove(&stamp(row, index)) {
                owned.push((row, slot));
            }
        };
        for row in rows {
            observe(row);
        }
        if !ambiguous {
            // Linux can omit live rows from a successful dump during churn.
            // Keep every match, and share the next read across all misses.
            for _ in 1..crate::fib::MAX_MISSED_READS {
                if pending.is_empty() {
                    break;
                }
                tokio::time::sleep(crate::fib::MISSED_READ_PAUSE).await;
                for row in guard
                    .read(|id| id == self.table, kernel.encap_snapshot(self.table))
                    .await?
                {
                    if let Some(slot) = pending.remove(&stamp(row, index)) {
                        owned.push((row, slot));
                    }
                }
            }
            for slot in pending.into_values() {
                self.release(slot)?;
            }
        }
        self.sync()?;
        Ok(owned)
    }

    pub fn matches_any(&self, rows: &[Route]) -> Result<bool, String> {
        let observed: std::collections::HashSet<Stamp> =
            rows.iter().map(|&row| stamp(row, self.vrf_index)).collect();
        if observed.is_empty() || self.end == 0 {
            return Ok(false);
        }
        let mut page = [0; 8192];
        let mut i = 0;
        while i < self.end {
            let chunk = (self.end - i).min(256);
            let len = usize::try_from(chunk * SLOT).expect("receipt page");
            self.file
                .read_exact_at(&mut page[..len], i * SLOT)
                .map_err(|e| e.to_string())?;
            if page[..len]
                .as_chunks::<32>()
                .0
                .iter()
                .any(|slot| observed.contains(slot))
            {
                return Ok(true);
            }
            i += chunk;
        }
        Ok(false)
    }

    fn write(&self, slot: u64, value: &Stamp) -> Result<(), String> {
        self.file
            .write_all_at(value, slot * SLOT)
            .map_err(|e| e.to_string())
    }
    pub fn reserve(&mut self, route: Route, vrf_index: u32) -> Result<u64, String> {
        // A failed write changes neither the free slots nor the length.
        let slot = self.free.last().copied().unwrap_or(self.end);
        self.write(slot, &stamp(route, vrf_index))?;
        if self.free.pop().is_none() {
            self.end += 1;
        }
        Ok(slot)
    }
    pub fn check(&self, slot: u64, route: Route, vrf_index: u32) -> Result<(), String> {
        let mut bytes = [0; 32];
        self.file
            .read_exact_at(&mut bytes, slot * SLOT)
            .map_err(|e| e.to_string())?;
        if bytes != stamp(route, vrf_index) {
            return Err("SRv6 encap ownership changed".into());
        }
        Ok(())
    }
    pub fn release(&mut self, slot: u64) -> Result<(), String> {
        // The slot can be used again even when clearing it fails.
        self.free.push(slot);
        self.write(slot, &[0; 32])
    }
    // Every later write fails, as on a full disk.
    #[cfg(test)]
    pub fn fail_writes(&mut self) {
        use std::os::fd::AsRawFd;
        let file = File::open(format!("/proc/self/fd/{}", self.file.as_raw_fd())).unwrap();
        self.file.relock(FlockArg::LockSharedNonblock).unwrap();
        self.file = Flock::lock(file, FlockArg::LockSharedNonblock)
            .map_err(|(_, e)| e)
            .unwrap();
    }
    pub fn sync(&mut self) -> Result<(), String> {
        #[cfg(test)]
        std::thread::sleep(self.slow);
        if self.free.len() as u64 == self.end && self.end != 0 {
            self.file.set_len(0).map_err(|e| e.to_string())?;
            self.end = 0;
            self.free.clear();
        }
        self.file.sync_data().map_err(|e| e.to_string())
    }
}
