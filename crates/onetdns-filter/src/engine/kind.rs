#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleKind {
    Block,
    Allow,
    Rewrite,
    Rpz,
    LocalZone,
}

impl RuleKind {
    pub fn name(self) -> &'static str {
        match self {
            RuleKind::Block => "block",
            RuleKind::Allow => "allow",
            RuleKind::Rewrite => "rewrite",
            RuleKind::Rpz => "rpz",
            RuleKind::LocalZone => "local_zone",
        }
    }
}
