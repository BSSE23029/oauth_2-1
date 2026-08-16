#![no_std]
#![forbid(unsafe_code)]

//! Allocation-free OAuth 2.1 building blocks for clients and authorization servers.
//!
//! This crate owns protocol state and policy while clocks, entropy, persistence,
//! consent, and transport remain platform concerns supplied by the application.

mod client;
mod domain;
mod pkce;
mod server;
mod storage;
mod traits;

pub use client::{Client, ClientError};
pub use domain::{
    AuthorizationCode, AuthorizationGrant, AuthorizationRequest, ClientId, PkceChallenge,
    PkceVerifier, Session, Token, MAX_CLIENT_ID_LEN,
};
pub use pkce::PkceEngine;
pub use server::{Server, ServerError};
pub use storage::{PersistentSessionSlot, SessionSlotError, SESSION_REGION_SIZE};
pub use traits::{ClientStorage, Clock, ServerStorage};
