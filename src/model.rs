//! Finding states and kinds, shared by the scan cycle, the store and the TUI.

use std::fmt;

macro_rules! str_enum {
    ($(#[$m:meta])* $name:ident { $($var:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($var),+ }
        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $($name::$var => $s),+ }
            }
            pub fn parse(s: &str) -> Option<Self> {
                match s { $($s => Some($name::$var),)+ _ => None }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }
    };
}

str_enum! {
    /// Where a finding is in its removal.
    Status {
        Review = "review",
        Queued = "queued",
        Requested = "requested",
        ConfirmLink = "confirm_link",
        FormTask = "form_task",
        FormDone = "form_done",
        FollowedUp = "followed_up",
        Unresolved = "unresolved",
        Removed = "removed",
        NotMe = "not_me",
        Exposed = "exposed",
        CheckManually = "check_manually",
        Checked = "checked",
    }
}

str_enum! {
    Kind {
        Listing = "listing",
        Web = "web",
        Breach = "breach",
        Check = "check",
        Preemptive = "preemptive",
    }
}

str_enum! {
    /// How the finding was seen: the broker's own search page, a search-index `site:` query,
    /// a general web query, HIBP, typed in from the TUI, or the catalog (preemptive opt-outs).
    Via {
        Direct = "direct",
        Index = "index",
        Web = "web",
        Hibp = "hibp",
        Manual = "manual",
        Catalog = "catalog",
    }
}

impl Status {
    /// States that wait on you.
    pub fn needs_me(self) -> bool {
        matches!(self, Status::Review | Status::ConfirmLink | Status::FormTask | Status::Unresolved | Status::CheckManually)
    }

    /// States where a listing is believed to be up and a removal is under way or pending.
    pub fn active(self) -> bool {
        matches!(
            self,
            Status::Review
                | Status::Queued
                | Status::Requested
                | Status::ConfirmLink
                | Status::FormTask
                | Status::FormDone
                | Status::FollowedUp
                | Status::Unresolved
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            Status::Review => "review",
            Status::Queued => "queued",
            Status::Requested => "requested",
            Status::ConfirmLink => "confirm link",
            Status::FormTask => "form task",
            Status::FormDone => "form sent",
            Status::FollowedUp => "followed up",
            Status::Unresolved => "unresolved",
            Status::Removed => "removed",
            Status::NotMe => "not me",
            Status::Exposed => "exposed",
            Status::CheckManually => "check",
            Status::Checked => "checked",
        }
    }
}
