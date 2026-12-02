//! Shared schema vectors exercise the real strict loader, including semantic caps.
use shell_warden::checker::config::load_str;

#[test]
fn v4_schema_vectors_match_loader() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config_v4");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("manifest.json")).unwrap()).unwrap();
    for fixture in manifest["fixtures"].as_array().unwrap() {
        let name = fixture["path"].as_str().unwrap();
        let text = std::fs::read_to_string(root.join(name)).unwrap();
        assert_eq!(
            load_str(&text).is_ok(),
            fixture["valid"].as_bool().unwrap(),
            "{name}"
        );
    }
}
