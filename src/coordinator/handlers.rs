//! Coordinator HTTP handlers, split by area. Each submodule adds methods
//! to `SyncCoordinator`; dispatch lives in `super::SyncCoordinator::dispatch_do`.

mod blobs;
mod history;
mod schema;
mod sync;
