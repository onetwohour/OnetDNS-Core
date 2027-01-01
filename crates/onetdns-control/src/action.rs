#[derive(Debug, Clone, Copy)]
pub enum Action {
    Resolved,
    Blocked,
    Rewritten,
    Denied,
    Throttled,
    ServFail,
    Refused,
}

impl Action {
    /// Every query ends in exactly one of these, so the total equals their sum.
    pub const ALL: [Action; 7] = [
        Action::Resolved,
        Action::Blocked,
        Action::Rewritten,
        Action::Denied,
        Action::Throttled,
        Action::ServFail,
        Action::Refused,
    ];

    pub(crate) fn index(self) -> usize {
        self as usize
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Action::Resolved => "resolved",
            Action::Blocked => "blocked",
            Action::Rewritten => "rewritten",
            Action::Denied => "denied",
            Action::Throttled => "throttled",
            Action::ServFail => "servfail",
            Action::Refused => "refused",
        }
    }
}
