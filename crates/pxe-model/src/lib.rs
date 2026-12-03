//! Declarative data: payloads, recipes, menu, clients, protected list, jobs, approvals, events, audit records.
//!
//! Pure: no I/O. Milestone 2 holds the machine identities and the policy snapshot the
//! proxyDHCP decision reads.

pub mod ident;
pub mod policy;

pub use ident::{Mac, ParseIdentError, Uuid};
pub use policy::{
    ActiveJob, BootArch, ClientSetting, FirstStage, JobAuthorization, Policy, PolicySnapshot,
    ProtectedEntry, ProtectedList, Refusal, StageFile, Standing,
};
