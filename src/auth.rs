use crate::{custody::Store, ipc};
use std::{collections::BTreeMap, io, net::Shutdown, os::unix::net::UnixStream, time::Instant};
use subtle::ConstantTimeEq;

pub type Id = [u8; 16];
pub const ADMIN: Id = ipc::ZERO;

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
    pub store: Store,
    pub inventory: crate::inventory::Overlay,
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
    pub fn durable(
        uid: u32,
        store: Store,
        inventory: crate::inventory::Overlay,
    ) -> io::Result<Self> {
        let mut apps = BTreeMap::new();
        for (idx, a) in store.policy().apps.iter().enumerate() {
            if !store.revoked(idx) {
                Self::insert(&mut apps, a.app, a.scopes)?;
            }
        }
        Self::insert(&mut apps, ADMIN, 0)?;
        Ok(Self {
            uid,
            generation: random()?,
            apps,
            stopping: false,
            store,
            inventory,
        })
    }

    pub fn version(&self) -> u16 {
        ipc::VERSION
    }

    pub fn publish(&self, mut channel: UnixStream) -> io::Result<()> {
        // The owner alone receives capabilities over the inherited channel.
        let mut response = Vec::with_capacity(19 + self.apps.len() * 48);
        response.extend_from_slice(&self.version().to_be_bytes());
        response.extend_from_slice(&self.generation);
        response.push(self.apps.len() as u8);
        for (id, app) in &self.apps {
            response.extend_from_slice(id);
            response.extend_from_slice(&app.capability);
        }
        ipc::write_all(&mut channel, &response, Instant::now() + ipc::DEADLINE)?;
        channel.shutdown(Shutdown::Write)?;
        Ok(())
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
            ipc::CUSTODY_INTENT => 16,
            ipc::CUSTODY_STATUS => 32,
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
