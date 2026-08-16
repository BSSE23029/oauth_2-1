#![no_std]
#![forbid(unsafe_code)]

//! Allocation-free OAuth 2.1 building blocks for clients and authorization servers.
//!
//! This crate owns protocol state and policy while clocks, entropy, persistence,
//! consent, and transport remain platform concerns supplied by the application.

mod application;
mod backend;
mod client;
mod consent;
mod domain;
mod flow;
mod http;
mod message;
mod pkce;
mod refresh;
mod scope;
mod server;
mod storage;
mod traits;
mod wire;

pub use application::OAuthApplication;
pub use backend::{FixedServerStorage, FixedStorageError};
pub use client::{AuthorizationStart, Client, ClientError};
pub use consent::{evaluate_consent, ConsentDecision, ConsentError, ConsentPolicy};
pub use domain::{
    AuthorizationCode, AuthorizationGrant, AuthorizationRequest, AuthorizationState, ClientId,
    PkceChallenge, PkceVerifier, RedirectUri, Session, Token, TokenRecord, MAX_CLIENT_ID_LEN,
    MAX_REDIRECT_URI_LEN,
};
pub use flow::{
    begin_client_authorization, continue_client_authorization, finish_client_authorization,
    serve_authorization, serve_token, ClientFlowError, ProtocolStatus, ServerFlowError,
};
pub use http::{
    decode_form_value, validate_http_endpoint, ChannelSecurity, FormError, HttpEndpoint, HttpError,
    HttpMethod, SecureTransport, APPLICATION_FORM_URLENCODED,
};
pub use message::{
    decode_authorization, decode_token_request, encode_authorization, encode_token_request,
    AuthorizationMessage, MessageError, TokenRequestMessage, MAX_MESSAGE_SIZE,
};
pub use pkce::PkceEngine;
pub use refresh::{FixedRefreshTokens, RefreshError, RefreshFamilyId, RefreshGrant, RefreshToken};
pub use scope::{ScopeError, ScopeSet, MAX_SCOPE_LEN};
pub use server::{Server, ServerError, ACCESS_TOKEN_TTL_SECONDS, AUTHORIZATION_CODE_TTL_SECONDS};
pub use storage::{PersistentSessionSlot, SessionSlotError, SESSION_REGION_SIZE};
pub use traits::{ClientStorage, Clock, ServerStorage};
pub use wire::{read_frame, write_frame, Frame, WireError, WireKind, WIRE_VERSION};
