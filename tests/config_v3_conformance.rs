//! Historical v3 fixtures stay immutable and require explicit offline migration.
use shell_warden::checker::{config::load_str, migrate};

#[test]
fn v3_requires_explicit_migration() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config_v3");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    let fixtures = manifest["fixtures"].as_array().unwrap();
    assert!(fixtures.len() >= 20);
    for fixture in fixtures {
        let name = fixture["path"].as_str().unwrap();
        let text = std::fs::read_to_string(root.join(name)).unwrap();
        assert!(load_str(&text).is_err(), "{name}: retired version");
        if fixture["valid"] == true {
            let migrated = migrate::v3(name, &text).unwrap();
            assert!(load_str(&migrated).is_ok(), "{name}");
        }
    }
}
