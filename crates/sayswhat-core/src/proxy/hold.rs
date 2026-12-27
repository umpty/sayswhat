//! Messages that wait for a person.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use tokio::sync::oneshot;

use crate::head::{Field, Fields};
use crate::traffic::{Side, State, Traffic};

/// The largest body that can be changed by hand.
pub(super) const EDITABLE: usize = 8 * 1024 * 1024;

/// What a person made of a message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Edited {
    /// The method and the path with its query, for a request.
    pub line: Option<(String, String)>,
    pub status: Option<u16>,
    pub headers: Vec<(String, String)>,
    /// The new body, without any coding, or nothing when it stays as it was.
    pub body: Option<Vec<u8>>,
}

impl Edited {
    pub(super) fn fields(&self) -> Fields {
        let new = |(name, value): &(String, String)| Field::new(name.clone(), value.clone());
        Fields(self.headers.iter().map(new).collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Release {
    Go,
    Change(Box<Edited>),
    Drop,
}

/// Takes a message off the list when its connection ends before a person answered.
struct Forget<'a>(&'a Holds, u64);

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        self.0
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.1);
    }
}

/// Every message that waits, by the number of its exchange.
#[derive(Debug, Default)]
pub struct Holds(Mutex<BTreeMap<u64, oneshot::Sender<Release>>>);

impl Holds {
    /// Lets a message go. Answers whether it was still waiting.
    pub fn release(&self, id: u64, release: Release) -> bool {
        let waiting = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        waiting.is_some_and(|waiting| waiting.send(release).is_ok())
    }

    /// Lets everything go as it is.
    pub fn release_all(&self) {
        for (_, waiting) in
            std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
        {
            _ = waiting.send(Release::Go);
        }
    }

    pub(super) async fn wait(&self, traffic: &Traffic, id: u64, side: Side) -> Release {
        let (sender, receiver) = oneshot::channel();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, sender);
        traffic.update(id, |row| row.state = State::Held(side));
        let _forget = Forget(self, id);
        let release = receiver.await.unwrap_or(Release::Go);
        traffic.update(id, |row| {
            if matches!(row.state, State::Held(_)) {
                row.state = State::Active;
            }
        });
        release
    }
}
