//! The core of sayswhat: a proxy that keeps what goes through it, and everything that is done with
//! what it kept.

#![forbid(unsafe_code)]

pub mod authority;
pub mod body;
pub mod curl;
pub mod filter;
pub mod frames;
pub mod har;
pub mod head;
pub mod json;
pub mod media;
pub mod moment;
pub mod places;
pub mod proxy;
pub mod redact;
pub mod rules;
pub mod summary;
pub mod text;
pub mod traffic;
pub mod upstream;
