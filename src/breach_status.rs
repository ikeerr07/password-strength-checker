use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BreachStatus {
    #[default]
    Skipped,
    Found,
    NoMatch,
    Unavailable,
}

#[cfg(feature = "reports")]
impl BreachStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Skipped => "Not checked",
            Self::Found => "Found in known breaches",
            Self::NoMatch => "No match in dataset",
            Self::Unavailable => "Unavailable",
        }
    }
}
