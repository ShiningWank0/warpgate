//! Entry points (protocols) an administrator has disabled for a user, and the
//! gate every way in goes through: a login's credential policy, a ticket and
//! an API token. A disabled account is closed at every entry point. The Kani
//! harness `security/kani/entry_point_policy.rs` checks it for every set of
//! disabled entry points, both states of the account and every answer of the
//! policy behind it. This file uses only `core`.

/// A way into Warpgate. One per `Protocol`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryPoint {
    Http,
    Ssh,
    MySql,
    Postgres,
    Kubernetes,
    Vnc,
    Rdp,
}

impl EntryPoint {
    pub const ALL: [Self; 7] = [
        Self::Http,
        Self::Ssh,
        Self::MySql,
        Self::Postgres,
        Self::Kubernetes,
        Self::Vnc,
        Self::Rdp,
    ];

    const fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// The entry points disabled for one user. Empty unless an administrator
/// chose "Disabled" for one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisabledEntryPoints(u8);

impl DisabledEntryPoints {
    pub const NONE: Self = Self(0);

    /// Every entry point.
    pub const ALL: Self = {
        let mut bits = 0;
        let mut rest: &[EntryPoint] = &EntryPoint::ALL;
        while let [entry, tail @ ..] = rest {
            bits |= entry.bit();
            rest = tail;
        }
        Self(bits)
    };

    /// The entry points closed to an account: every one while an
    /// administrator has disabled the whole account, otherwise `per_entry`,
    /// the ones disabled one by one (kept as they are for when the account
    /// is enabled again).
    #[must_use]
    pub const fn for_account(account_disabled: bool, per_entry: Self) -> Self {
        if account_disabled {
            return Self::ALL;
        }
        per_entry
    }

    #[must_use]
    pub const fn with(self, entry: EntryPoint) -> Self {
        Self(self.0 | entry.bit())
    }

    #[must_use]
    pub const fn contains(self, entry: EntryPoint) -> bool {
        self.0 & entry.bit() != 0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The answer for a way in through `entry`: `refused` when the entry point is
/// disabled, without asking `inner`, which stands for everything else that
/// decides (the credentials given, MFA, the account policy). Otherwise exactly
/// what `inner` answers.
pub fn gate<T>(
    disabled: DisabledEntryPoints,
    entry: EntryPoint,
    inner: impl FnOnce() -> T,
    refused: T,
) -> T {
    if disabled.contains(entry) {
        return refused;
    }
    inner()
}
