use waf::{
    modruntime::{Spec, order},
    module::Manifest,
};

fn spec(id: &str, version: &str, requires: &[(&str, &str)], optional: &[(&str, &str)]) -> Spec {
    let mut manifest = Manifest::new(id, version);
    manifest.requires = requires
        .iter()
        .map(|&(id, version)| (id.into(), version.into()))
        .collect();
    manifest.optional = optional
        .iter()
        .map(|&(id, version)| (id.into(), version.into()))
        .collect();
    Spec {
        manifest,
        executable: Default::default(),
        arguments: Vec::new(),
        directory: Default::default(),
    }
}

#[test]
fn orders_required_and_present_optional_dependencies() {
    let modules = vec![
        spec("auth", "1.0.0", &[], &[]),
        spec("policy", "1.2.0", &[], &[]),
        spec(
            "app",
            "1.0.0",
            &[("policy", "^1.0.0")],
            &[("auth", "1.0.0"), ("disabled", "^1.0.0")],
        ),
        spec(
            "fanout",
            "0.1.0",
            &[("app", "^1.0.0"), ("auth", "^1.0.0")],
            &[],
        ),
    ];
    let result = order(modules).unwrap();
    let ids: Vec<_> = result
        .iter()
        .map(|item| item.manifest.id.as_str())
        .collect();
    assert_eq!(ids, ["auth", "policy", "app", "fanout"]);
}

#[test]
fn rejects_missing_incompatible_and_cyclic_dependencies() {
    let first = spec("first", "1.0.0", &[("second", "^1.0.0")], &[]);
    let wrong = spec("second", "2.0.0", &[], &[]);
    let cycle = spec("second", "1.0.0", &[], &[("first", "1.0.0")]);
    for (modules, message) in [
        (vec![first.clone()], "missing or disabled"),
        (vec![first.clone(), wrong], "installed 2.0.0"),
        (vec![first.clone(), cycle], "dependency cycle"),
        (vec![first.clone(), first], "duplicate module"),
    ] {
        let error = order(modules).err().expect("invalid dependency graph");
        assert!(error.to_string().contains(message), "{error}");
    }
}
