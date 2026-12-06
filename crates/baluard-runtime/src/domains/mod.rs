//! Borrowed domain sub-handles over [`crate::state::VaultState`].

pub mod auth;
pub mod ciphers;
pub mod devices;
pub mod spaces;
pub mod sync;

pub use auth::AuthHandle;
pub use ciphers::CiphersHandle;
pub use devices::DevicesHandle;
pub use spaces::SpacesHandle;
pub use sync::SyncHandle;
