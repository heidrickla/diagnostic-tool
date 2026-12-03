//! The types Diagnostic Tool, its support relay, the technician dashboard and the agent share:
//! the command catalog and its argument rule, the wire envelope and every message, cursors,
//! execution ids, action records, view models, limits, the recovery key type, the filter that
//! keeps recovery keys out of what leaves the PC, and the sealed key frame.
//!
//! Platform-neutral by rule: no Windows code, and only `serde`, `serde_json` and `zeroize`,
//! so the relay can vendor it and build it on Linux.

pub mod action;
pub mod args;
pub mod catalog;
pub mod console;
pub mod envelope;
pub mod exec;
pub mod filter;
pub mod grant;
pub mod ids;
pub mod key;
pub mod limits;
pub mod messages;
pub mod recovery;
pub mod request;
pub mod seal;
pub mod session;
pub mod text;
pub mod view;

#[cfg(test)]
mod zeroing;
