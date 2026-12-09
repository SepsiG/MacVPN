//! The DLL's texts are the shared l10n table's (plan R9).
#![allow(non_snake_case)]

use WinVPNPLAP::texts::{Lang, TABLE, Text, text};

#[test]
fn every_text_is_an_entry_of_the_shared_table_with_the_same_hungarian() {
    let json: serde_json::Value = serde_json::from_str(include_str!("../../core/l10n/strings.json")).unwrap();
    for (t, en, hu) in &TABLE {
        let entry = &json["strings"][*en];
        assert!(entry.is_object(), "{en:?} is not in strings.json");
        assert_eq!(entry["hu"], *hu, "{en:?}");
        if let Some(only) = entry.get("only") {
            assert!(only.as_array().unwrap().iter().any(|o| o == "windows"), "{en:?} is not shown on Windows");
        }
        assert!(entry.get("variants").and_then(|v| v.get("windows")).is_none(), "{en:?} has a Windows variant");
        assert_eq!((text(*t, Lang::En), text(*t, Lang::Hu)), (*en, *hu));
    }
}

#[test]
fn every_text_has_exactly_one_row() {
    for t in Text::ALL {
        assert_eq!(TABLE.iter().filter(|r| r.0 == t).count(), 1, "{t:?}");
    }
}

#[test]
fn hungarian_follows_the_primary_language() {
    assert_eq!(Lang::from_langid(0x040e), Lang::Hu);
    assert_eq!(Lang::from_langid(0x0409), Lang::En);
    assert_eq!(Lang::from_langid(0x0407), Lang::En);
    assert_eq!(Lang::from_langid(0), Lang::En);
}
