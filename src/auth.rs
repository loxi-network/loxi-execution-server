use crate::{ipc, platform};
use std::{collections::BTreeMap, io, net::Shutdown, os::unix::net::UnixStream, time::Instant};
use subtle::ConstantTimeEq;

pub type Id = [u8; 16];
const MAX_APPS: usize = 16;
pub const ADMIN: Id = ipc::ZERO;
pub const ALL_SCOPES: u8 = 0x0f;

struct App {
    capability: [u8; 32],
    scopes: u8,
    revoked: bool,
}

pub struct Authority {
    pub uid: u32,
    pub generation: Id,
    apps: BTreeMap<Id, App>,
    pub stopping: bool,
}

pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| io::ErrorKind::Other)?;
    if bytes == [0; N] {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(bytes)
}

impl Authority {
    pub fn bootstrap(mut channel: UnixStream, uid: u32) -> io::Result<Self> {
        if platform::peer_uid(&channel)? != uid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let until = Instant::now() + ipc::DEADLINE;
        let mut header = [0; 3];
        ipc::read_exact(&mut channel, &mut header, until)?;
        let count = header[2] as usize;
        if header[..2] != ipc::VERSION.to_be_bytes() || !(1..=MAX_APPS).contains(&count) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut apps = BTreeMap::new();
        for _ in 0..count {
            let mut entry = [0; 17];
            ipc::read_exact(&mut channel, &mut entry, until)?;
            let id: Id = entry[..16].try_into().unwrap();
            let scopes = entry[16];
            if id == ADMIN || scopes == 0 || scopes & !ALL_SCOPES != 0 || apps.contains_key(&id) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Self::insert(&mut apps, id, scopes)?;
        }
        ipc::expect_eof(&mut channel, until)?;
        Self::insert(&mut apps, ADMIN, 0)?;
        let generation = random()?;
        // The owner alone receives capabilities over the inherited channel.
        let mut response = Vec::with_capacity(19 + apps.len() * 48);
        response.extend_from_slice(&ipc::VERSION.to_be_bytes());
        response.extend_from_slice(&generation);
        response.push(apps.len() as u8);
        for (id, app) in &apps {
            response.extend_from_slice(id);
            response.extend_from_slice(&app.capability);
        }
        ipc::write_all(&mut channel, &response, Instant::now() + ipc::DEADLINE)?;
        channel.shutdown(Shutdown::Write)?;
        Ok(Self {
            uid,
            generation,
            apps,
            stopping: false,
        })
    }

    fn insert(apps: &mut BTreeMap<Id, App>, id: Id, scopes: u8) -> io::Result<()> {
        let capability = random()?;
        if apps
            .values()
            .any(|app| bool::from(app.capability.ct_eq(&capability)))
        {
            return Err(io::ErrorKind::Other.into());
        }
        apps.insert(
            id,
            App {
                capability,
                scopes,
                revoked: false,
            },
        );
        Ok(())
    }

    pub fn authenticate(&self, uid: u32, id: &Id, cap: &[u8; 32]) -> bool {
        uid == self.uid
            && !self.stopping
            && self
                .apps
                .get(id)
                .is_some_and(|app| bool::from(app.capability.ct_eq(cap)) && !app.revoked)
    }

    pub fn live(&self, uid: u32, id: &Id) -> bool {
        uid == self.uid && !self.stopping && self.apps.get(id).is_some_and(|app| !app.revoked)
    }

    pub fn permits(&self, id: &Id, op: u8) -> bool {
        if *id == ADMIN {
            return matches!(op, ipc::REVOKE | ipc::SHUTDOWN);
        }
        let bit = match op {
            ipc::START => 1,
            ipc::STATUS => 2,
            ipc::CANCEL => 4,
            ipc::READ_TERMINAL => 8,
            _ => return false,
        };
        self.apps.get(id).is_some_and(|app| app.scopes & bit != 0)
    }

    pub fn revoke(&mut self, id: Id) -> bool {
        if id == ADMIN {
            return false;
        }
        match self.apps.get_mut(&id) {
            Some(app) => {
                app.revoked = true;
                true
            }
            None => false,
        }
    }
}
