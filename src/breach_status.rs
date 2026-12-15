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
