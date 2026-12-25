//! Removal requests out over SMTP, broker replies in over IMAP, and the policy that decides
//! which links in those replies get followed.

pub mod imap;
pub mod links;
pub mod smtp;
