//! The phases an application upgrade moves through.

use serde::{Deserialize, Serialize};

use crate::manifest::WireValue;

/// A phase of an application upgrade, as the application-upgrade UI reports it
/// and as the durable journal stores it.
///
/// The words are frozen: a journal written by one release is read by another.
/// The journal holds a [`Tolerant`](crate::manifest::Tolerant) phase, so a word
/// a later release introduced is kept rather than refused.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradePhase {
    Checking,
    Downloading,
    Verifying,
    Staging,
    Applying,
    AwaitingElevation,
    Restarting,
    RebootRequired,
}

impl UpgradePhase {
    /// The stored and reported word for this phase.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Checking => "checking",
            Self::Downloading => "downloading",
            Self::Verifying => "verifying",
            Self::Staging => "staging",
            Self::Applying => "applying",
            Self::AwaitingElevation => "awaiting_elevation",
            Self::Restarting => "restarting",
            Self::RebootRequired => "reboot_required",
        }
    }
}

impl std::fmt::Display for UpgradePhase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl WireValue for UpgradePhase {
    fn as_wire_str(&self) -> &'static str {
        self.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Tolerant;

    #[test]
    fn every_phase_keeps_its_word_both_ways() {
        for (phase, word) in [
            (UpgradePhase::Checking, "checking"),
            (UpgradePhase::Downloading, "downloading"),
            (UpgradePhase::Verifying, "verifying"),
            (UpgradePhase::Staging, "staging"),
            (UpgradePhase::Applying, "applying"),
            (UpgradePhase::AwaitingElevation, "awaiting_elevation"),
            (UpgradePhase::Restarting, "restarting"),
            (UpgradePhase::RebootRequired, "reboot_required"),
        ] {
            let json = format!("\"{word}\"");
            assert_eq!(phase.as_str(), word);
            assert_eq!(serde_json::to_string(&phase).expect("write phase"), json);
            assert_eq!(
                serde_json::from_str::<Tolerant<UpgradePhase>>(&json).expect("read phase"),
                Tolerant::Known(phase)
            );
        }
    }
}
