//! Typed runtime error surface for `baluard-runtime` domain modules.

use baluard_core::error::BaluardError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickUnlockFailure {
    /// Credential guess failed; burns shared rate-limit budget.
    Guess,
    /// Credential proved itself, but post-proof hardware or key state failed; budget-neutral.
    Proven,
}

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("vault not opened")]
    NotOpened,
    #[error("vault is locked")]
    Locked,
    #[error("vault changed during operation")]
    VaultSwitched,
    #[error("master password incorrect")]
    WrongPassword,
    #[error("invalid PIN ({attempts_remaining} attempts remaining)")]
    WrongPin { attempts_remaining: u32 },
    #[error("PIN quick-unlock disabled after repeated failures")]
    PinEscrowExhausted,
    #[error("too many failed attempts; retry in {retry_after_secs}s")]
    RateLimited {
        retry_after_secs: u64,
        locked_out: bool,
    },
    #[error("{detail}")]
    QuickUnlock {
        kind: QuickUnlockFailure,
        detail: String,
    },
    #[error("{0}")]
    UvRequired(String),
    #[error("This is a read-only view of the vault.")]
    ReadOnlyView,
    #[error("{0}")]
    InvalidInput(String),
    #[error("unknown action: {0}")]
    UnknownAction(String),
    #[error("{0}")]
    PermissionDenied(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    FeatureDisabled(String),
    #[error("operation timed out")]
    TimedOut,
    #[error(transparent)]
    Core(#[from] BaluardError),
    #[error("{0}")]
    Internal(String),
}

impl RuntimeError {
    /// True when the failure represents a credential guess that should burn
    /// the shared brute-force rate-limit budget.
    pub fn burns_rate_limit(&self) -> bool {
        matches!(
            self,
            Self::WrongPassword
                | Self::WrongPin { .. }
                | Self::PinEscrowExhausted
                | Self::QuickUnlock {
                    kind: QuickUnlockFailure::Guess,
                    ..
                }
        )
    }
}

impl From<RuntimeError> for String {
    fn from(err: RuntimeError) -> Self {
        err.to_string()
    }
}
