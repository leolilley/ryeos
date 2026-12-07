use super::theme::Tone;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticLevel {
    Info,
    Warning,
    Error,
}

impl DiagnosticLevel {
    pub fn tone(self) -> Tone {
        match self {
            Self::Info => Tone::Neutral,
            Self::Warning => Tone::Warn,
            Self::Error => Tone::Danger,
        }
    }
}

/// One message to the person at the terminal. An error or a warning names
/// its cause (`message`) and what to do about it (`fix`); the constructors
/// take both, and `fix` is private so no other code can build one without
/// it. An informational message has no fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub level: DiagnosticLevel,
    pub heading: Option<String>,
    pub message: String,
    pub context: Vec<String>,
    fix: Option<String>,
}

impl Diagnostic {
    pub fn info(message: impl Into<String>) -> Self {
        Self {
            level: DiagnosticLevel::Info,
            heading: None,
            message: message.into(),
            context: Vec::new(),
            fix: None,
        }
    }

    pub fn error(message: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            level: DiagnosticLevel::Error,
            heading: None,
            message: message.into(),
            context: Vec::new(),
            fix: Some(fix.into()),
        }
    }

    pub fn warning(message: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            level: DiagnosticLevel::Warning,
            heading: None,
            message: message.into(),
            context: Vec::new(),
            fix: Some(fix.into()),
        }
    }

    pub fn with_heading(mut self, heading: impl Into<String>) -> Self {
        self.heading = Some(heading.into());
        self
    }

    pub fn with_context(mut self, value: impl Into<String>) -> Self {
        self.context.push(value.into());
        self
    }

    /// What to do about it. Always present on an error or a warning.
    pub fn fix(&self) -> Option<&str> {
        self.fix.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn informational_diagnostics_use_the_neutral_tone() {
        let diagnostic = Diagnostic::info("resolving surface");
        assert_eq!(diagnostic.level, DiagnosticLevel::Info);
        assert_eq!(diagnostic.level.tone(), Tone::Neutral);
        assert_eq!(diagnostic.fix(), None);
    }

    #[test]
    fn errors_and_warnings_always_carry_their_fix() {
        let error = Diagnostic::error("the node is not running", "run `ryeos start`");
        assert_eq!(error.level.tone(), Tone::Danger);
        assert_eq!(error.fix(), Some("run `ryeos start`"));
        let warning =
            Diagnostic::warning("a log directory is missing", "run `ryeos node host setup`");
        assert_eq!(warning.level.tone(), Tone::Warn);
        assert_eq!(warning.fix(), Some("run `ryeos node host setup`"));
    }
}
