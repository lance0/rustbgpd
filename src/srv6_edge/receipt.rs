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

pub(super) struct Receipts {
    directory: Arc<PinnedRuntimeStateDirectory>,
    host: HostIdentity,
}

pub(super) struct Claim {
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

    pub(super) fn sid_name(&self, sid: Ipv6Addr, behavior: Behavior, table: u32) -> String {
        format!(
            "srv6-v1-{}-{}-{}-{sid}-{behavior:?}-{table}-{SID_METRIC}",
            self.host.boot_id, self.host.netns.dev, self.host.netns.ino
        )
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
