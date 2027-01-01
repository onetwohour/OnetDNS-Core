use super::*;

impl Recursive {
    pub fn resolve_with(
        &self,
        request: &Message,
        ask: impl FnOnce(&Message) -> ResolveOutcome,
    ) -> ResolveOutcome {
        match self.denial(request) {
            Some(denied) => ResolveOutcome::Response(denied),
            None => self.learn(request, ask(request)),
        }
    }
}
