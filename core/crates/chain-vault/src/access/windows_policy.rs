//! A device pause lives in the strict catalog. The per-vault switch and
//! grants share one atomic file. Older readers must reject both new formats.
use super::{denied, files, Access, Grant, Policy, Session, Uuid};
use std::io;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Switch {
    pub vault: Uuid,
    pub revision: Uuid,
    enabled: bool,
}

impl Switch {
    pub(super) fn new(vault: Uuid, enabled: bool) -> Self {
        Self {
            vault,
            enabled,
            revision: Uuid::new_v4(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AgentAccess {
    vault: Uuid,
    root: Uuid,
    pause: Option<Uuid>,
    switch: Option<Switch>,
}

impl AgentAccess {
    pub fn paused(self) -> bool {
        self.pause.is_some()
    }

    pub fn enabled(self) -> bool {
        self.switch.is_some_and(|s| s.enabled)
    }

    pub fn active(self) -> bool {
        self.enabled() && !self.paused()
    }

    fn checked(self, access: &Access) -> io::Result<Policy> {
        let policy = access.policy()?.ok_or_else(denied)?;
        if !self.active()
            || access.vault != self.vault
            || policy.root != self.root
            || policy.agents != self.switch
            || access.current_catalog()?.pause_revision().is_some()
        {
            return Err(denied());
        }
        Ok(policy)
    }

    /// Check the originally authorized registration, including any disable /
    /// re-enable cycle. Callers also bind the image and their own scope.
    pub fn require(self, access: &Access) -> io::Result<()> {
        self.checked(access).map(drop)
    }

    pub(super) fn grants(self, access: &Access) -> io::Result<Vec<Grant>> {
        access.grants(self.checked(access)?)
    }
}

impl Access {
    pub fn agent_access(&self, session: &Session) -> io::Result<AgentAccess> {
        self.check(session)?;
        Ok(AgentAccess {
            vault: self.vault,
            root: self.root,
            switch: self.policy()?.and_then(|p| p.agents),
            pause: self.current_catalog()?.pause_revision(),
        })
    }

    /// The owner has reviewed this exact setting under an authenticated
    /// session. Never promote an old grant into an enabled vault on upgrade.
    pub fn set_agent_access(
        &self,
        session: &Session,
        expected: AgentAccess,
        enabled: bool,
        current: impl Fn() -> bool,
    ) -> io::Result<()> {
        let _catalog = files::lock(&self.catalog.with_extension("lock"))?;
        let _policy = files::lock(&self.directory.join("access.lock"))?;
        if self.agent_access(session)? != expected || !current() {
            return Err(denied());
        }
        let grants = self.read()?;
        self.owner_read(
            session,
            if enabled { "grant" } else { "revoke" },
            None,
            || {
                if !current() {
                    return Err(denied());
                }
                self.save_policy(&grants, &self.image, Switch::new(self.vault, enabled))
            },
        )
    }
}
