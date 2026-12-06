# Baluard

Domain language for the Baluard git-native password manager.

## Sync

**Vault Sync**:
The single runtime orchestration surface for Git repository operations on a vault, including initialization, remote configuration, manual commit/pull/push, remote probing, locked background fetch, cancelable clone, and revocation.
_Avoid_: Sync engine, git helper, manual sync

**Auto-Sync**:
The background coordinator that serializes unlocked vault mutations and periodic or debounced **Vault Sync** cycles under a single cycle lock, pausing when a merge conflict requires a decision.
_Avoid_: Background sync, sync loop

**P2P Sync**:
Direct peer-to-peer vault synchronization over an encrypted endpoint, gated by the active enrolled device roster and coordinated with **Auto-Sync** and **Vault Sync** roster updates.
_Avoid_: Mesh sync, direct sync
