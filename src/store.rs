//! Managed-bot registry data model (persistence = Matrix account-data).
//!
//! This module is deliberately free of any matrix-sdk dependency: it's the
//! pure, serializable data model + the lookup/merge logic, fully unit-tested.
//! The bot runtime owns the actual account-data read/write against the SDK and
//! (de)serializes [`ManagedBots`] through here.

use serde::{Deserialize, Serialize};

/// Default global account-data event type under which botfather stores its
/// registry. Reverse-DNS namespaced so it cannot collide with a spec event.
/// Override with `BOTFATHER_ACCOUNT_DATA_TYPE` (see `config.rs`); changing it
/// on an existing deployment starts from an empty registry.
pub const DEFAULT_ACCOUNT_DATA_TYPE: &str = "io.github.take-back-control.botfather.managed_bots";

/// One bot botfather created and still tracks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedBot {
    /// Localpart, e.g. `weeklydigestbot`.
    pub localpart: String,
    /// Full MXID, e.g. `@weeklydigestbot:example.org`.
    pub mxid: String,
    /// Current display name.
    pub display_name: String,
    /// MAS user id (ULID) — handle for deactivate/lookup.
    pub user_id: String,
    /// Current personal-session id (ULID) — handle for regenerate/revoke.
    pub session_id: String,
    /// MXID of the allowlisted requester who created it.
    pub created_by: String,
    /// Creation time, unix epoch seconds (stamped by the handler).
    pub created_at_unix: u64,
}

/// The whole registry — the account-data event content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedBots {
    #[serde(default)]
    pub bots: Vec<ManagedBot>,
}

impl ManagedBots {
    pub const fn len(&self) -> usize {
        self.bots.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.bots.is_empty()
    }

    /// Insert a new bot, or replace an existing entry with the same localpart.
    pub fn upsert(&mut self, bot: ManagedBot) {
        if let Some(existing) = self.bots.iter_mut().find(|b| b.localpart == bot.localpart) {
            *existing = bot;
        } else {
            self.bots.push(bot);
        }
    }

    /// Remove a bot by localpart. Returns the removed record if present.
    pub fn remove(&mut self, localpart: &str) -> Option<ManagedBot> {
        let idx = self.bots.iter().position(|b| b.localpart == localpart)?;
        Some(self.bots.remove(idx))
    }

    /// Find a tracked bot by localpart or full MXID, given without the leading
    /// `@`. Display names are not unique, so they do not identify a bot.
    pub fn resolve(&self, reference: &str) -> Option<&ManagedBot> {
        self.bots
            .iter()
            .find(|b| b.localpart == reference || b.mxid.strip_prefix('@') == Some(reference))
    }

    /// Mutable access to a tracked bot, by localpart.
    pub fn get_mut(&mut self, localpart: &str) -> Option<&mut ManagedBot> {
        self.bots.iter_mut().find(|b| b.localpart == localpart)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn bot(localpart: &str, name: &str) -> ManagedBot {
        ManagedBot {
            localpart: localpart.into(),
            mxid: format!("@{localpart}:example.org"),
            display_name: name.into(),
            user_id: format!("01USER{localpart}"),
            session_id: format!("01SESS{localpart}"),
            created_by: "@alice:example.org".into(),
            created_at_unix: 1_700_000_000,
        }
    }

    #[test]
    fn upsert_inserts_then_replaces() {
        let mut m = ManagedBots::default();
        m.upsert(bot("digestbot", "Digest"));
        assert_eq!(m.len(), 1);
        let mut updated = bot("digestbot", "Weekly Digest");
        updated.session_id = "01SESS_NEW".into();
        m.upsert(updated);
        assert_eq!(m.len(), 1, "same localpart must replace, not duplicate");
        assert_eq!(m.bots[0].display_name, "Weekly Digest");
        assert_eq!(m.bots[0].session_id, "01SESS_NEW");
    }

    #[test]
    fn remove_returns_record() {
        let mut m = ManagedBots::default();
        m.upsert(bot("digestbot", "Digest"));
        assert!(m.remove("digestbot").is_some());
        assert!(m.is_empty());
        assert!(m.remove("digestbot").is_none());
    }

    #[test]
    fn resolve_by_localpart_or_mxid() {
        let mut m = ManagedBots::default();
        m.upsert(bot("digestbot", "Weekly"));
        assert!(m.resolve("digestbot").is_some());
        assert!(m.resolve("digestbot:example.org").is_some());
        assert!(m.resolve("digestbot:other.example").is_none());
        assert!(m.resolve("Weekly").is_none());
    }

    #[test]
    fn round_trips_through_json() {
        let mut m = ManagedBots::default();
        m.upsert(bot("digestbot", "Digest"));
        let json = serde_json::to_string(&m).expect("serialize");
        let back: ManagedBots = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(m, back);
    }

    #[test]
    fn deserializes_missing_bots_as_empty() {
        let m: ManagedBots = serde_json::from_str("{}").expect("deserialize empty");
        assert!(m.is_empty());
    }
}
