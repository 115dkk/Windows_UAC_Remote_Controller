// SPDX-License-Identifier: GPL-2.0-or-later

use controller_runtime::ParkedPromptHandling;

#[test]
fn parked_prompt_handling_uses_the_two_kebab_case_json_values() {
    for (handling, json) in [
        (
            ParkedPromptHandling::DenyAfterDeadline,
            "\"deny-after-deadline\"",
        ),
        (ParkedPromptHandling::KeepWaiting, "\"keep-waiting\""),
    ] {
        assert_eq!(serde_json::to_string(&handling).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<ParkedPromptHandling>(json).unwrap(),
            handling
        );
    }
    for unknown in ["\"deny\"", "\"keep\"", "\"unknown\"", "null", "1"] {
        assert!(serde_json::from_str::<ParkedPromptHandling>(unknown).is_err());
    }
}
