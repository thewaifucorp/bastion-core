//! What a host hands the loop for one turn.

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

/// Who wrote a turn's input.
///
/// The owner of a turn is whom it is run *for*; the party is who is talking.
/// They differ when a worker answers a third party (a lead, a customer) on
/// the owner's behalf.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TurnParty {
    /// The owner, with the owner's authority.
    #[default]
    Owner,
    /// A third party the host has identified (a phone number, an e-mail, a
    /// contact id). Has none of the owner's authority: no cockpit command, no
    /// approval, no belief read or written, and only the capabilities named
    /// by [`TurnRequest::with_allowed_capabilities`].
    Counterpart {
        /// The host's identifier for them. Never logged, traced or sent to
        /// the model: only its hash leaves this value.
        id: String,
    },
}

impl TurnParty {
    /// True when the input was written by the owner.
    pub fn is_owner(&self) -> bool {
        matches!(self, Self::Owner)
    }

    /// `"owner"` or `"counterpart"`, for spans and logs.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Counterpart { .. } => "counterpart",
        }
    }

    /// Stable pseudonym of this counterpart for `owner`; `None` for the owner.
    ///
    /// A pseudonym, not anonymization: whoever knows the owner can still
    /// recover a short identifier such as a phone number by trying them all.
    pub fn counterpart_hash(&self, owner: &str) -> Option<String> {
        let Self::Counterpart { id } = self else {
            return None;
        };
        let mut hasher = Sha256::new();
        hasher.update((owner.len() as u64).to_be_bytes());
        hasher.update(owner.as_bytes());
        hasher.update(id.as_bytes());
        let digest = hasher.finalize();
        Some(digest[..16].iter().map(|b| format!("{b:02x}")).collect())
    }

    /// The owner under which this turn's session is stored. A counterpart's
    /// session has its own, so it is never the owner's most recent session,
    /// never opens the owner's history, and never opens another counterpart's.
    pub(crate) fn session_owner(&self, owner: &str) -> String {
        match self.counterpart_hash(owner) {
            None => owner.to_owned(),
            Some(hash) => format!("{owner}{COUNTERPART_SESSION_MARK}{hash}"),
        }
    }
}

/// Separates the owner from the counterpart hash in a session's stored owner.
pub(crate) const COUNTERPART_SESSION_MARK: &str = "#counterpart:";

/// Prints the variant only: the identifier is personal data.
impl fmt::Debug for TurnParty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Owner => f.write_str("Owner"),
            Self::Counterpart { .. } => f.write_str("Counterpart { id: [REDACTED] }"),
        }
    }
}

/// One turn, as a host asks for it ([`crate::agent::loop_::AgentLoop::run_turn_with`],
/// [`crate::agent::pool::AgentLoopPool::run_turn`]).
#[derive(Debug, Clone)]
pub struct TurnRequest {
    /// Who the turn is for. Scopes the session, memory, approvals.
    pub owner: String,
    /// The user's message.
    pub input: String,
    /// The session the turn reads and appends to. `None` = the owner's most
    /// recent session (created on first use), the historical
    /// `run_turn_for` behavior. `Some(id)` = the host's own session id: it
    /// is created for `owner` on first use and refused with
    /// `BastionError::SessionOwnerMismatch` if it belongs to someone else.
    pub session_id: Option<String>,
    /// The input comes from an untrusted source (SEC-05): the turn runs
    /// with no capability visible to the model.
    pub untrusted: bool,
    /// Opaque host context carried to every capability the turn dispatches
    /// ([`crate::capability::InvokeCtx::host_context`]). Never read by the
    /// core.
    pub host_context: Option<Arc<Value>>,
    /// Who wrote `input`.
    pub party: TurnParty,
    /// The only capabilities this turn may see or invoke. `None` = every one
    /// for the owner, none for a counterpart.
    pub allowed_capabilities: Option<HashSet<String>>,
}

impl TurnRequest {
    /// A trusted turn for `owner` in their most recent session.
    pub fn new(owner: impl Into<String>, input: impl Into<String>) -> Self {
        Self {
            owner: owner.into(),
            input: input.into(),
            session_id: None,
            untrusted: false,
            host_context: None,
            party: TurnParty::Owner,
            allowed_capabilities: None,
        }
    }

    /// A turn written by a third party, answered on behalf of `owner`.
    ///
    /// It runs in a session of its own for that counterpart unless
    /// [`TurnRequest::in_session`] names another. No capability is visible
    /// until [`TurnRequest::with_allowed_capabilities`] lists some.
    pub fn from_counterpart(
        owner: impl Into<String>,
        counterpart_id: impl Into<String>,
        input: impl Into<String>,
    ) -> Self {
        let mut request = Self::new(owner, input);
        request.party = TurnParty::Counterpart {
            id: counterpart_id.into(),
        };
        request.session_id = request
            .party
            .counterpart_hash(&request.owner)
            .map(|hash| format!("counterpart:{hash}"));
        request
    }

    /// Restrict the turn to these capabilities, on top of the persona's own
    /// `tools:` list.
    pub fn with_allowed_capabilities(mut self, names: HashSet<String>) -> Self {
        self.allowed_capabilities = Some(names);
        self
    }

    /// The capability limit this turn runs under; `None` = unrestricted.
    pub(crate) fn capability_limit(&self) -> Option<Arc<HashSet<String>>> {
        if self.untrusted {
            return Some(Arc::default());
        }
        match (&self.allowed_capabilities, &self.party) {
            (Some(names), _) => Some(Arc::new(names.clone())),
            (None, TurnParty::Owner) => None,
            (None, TurnParty::Counterpart { .. }) => Some(Arc::default()),
        }
    }

    /// Run the turn in the host-named session `session_id`.
    pub fn in_session(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    /// Mark the input as untrusted (or trusted).
    pub fn untrusted(mut self, untrusted: bool) -> Self {
        self.untrusted = untrusted;
        self
    }

    /// Attach the host's opaque per-turn context.
    pub fn with_host_context(mut self, context: Value) -> Self {
        self.host_context = Some(Arc::new(context));
        self
    }
}
