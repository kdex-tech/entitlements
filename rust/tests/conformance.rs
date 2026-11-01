//! Runs conformance/contextual.json, the normative cross-port vector file
//! (SPEC.md, Conformance). Every port runs every row.

use kdex_entitlements::{
    encode_resource_name, is_canonical_resource_name, BindError, Binding, Entitlements,
    EntitlementsChecker, Pattern, RequirementSet, Requirements,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../conformance/contextual.json"))
        .expect("conformance/contextual.json parses")
}

fn rows(section: &str) -> Vec<Value> {
    vectors()[section]
        .as_array()
        .unwrap_or_else(|| panic!("section {section} is an array"))
        .clone()
}

fn s(v: &Value) -> String {
    v.as_str().expect("string").to_string()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().expect("array").iter().map(s).collect()
}

fn checker(strict: bool) -> EntitlementsChecker {
    EntitlementsChecker::new(vec![], "bearer".to_string()).with_strict_requirements(strict)
}

fn single(scheme_list: Vec<String>) -> Requirements {
    let mut set = RequirementSet::new();
    set.insert("bearer".to_string(), scheme_list);
    vec![set]
}

fn bag(held: Vec<String>) -> Entitlements {
    let mut e = Entitlements::new();
    e.insert("bearer".to_string(), held);
    e
}

#[test]
fn conformance_match() {
    for row in rows("match") {
        let c = checker(row["strict"].as_bool().unwrap());
        let got = c.verify(&bag(strings(&row["held"])), &single(vec![s(&row["requirement"])]));
        assert_eq!(got, row["expect"].as_bool().unwrap(), "match/{}", row["name"]);
    }
}

#[test]
fn conformance_parse_once_matches_verify() {
    for row in rows("match") {
        let c = checker(row["strict"].as_bool().unwrap());
        let e = bag(strings(&row["held"]));
        let r = single(vec![s(&row["requirement"])]);
        let parsed = c.parse_entitlements(&e);
        assert_eq!(c.verify_parsed_entitlements(&parsed, &r), c.verify(&e, &r), "parse-once/{}", row["name"]);
    }
}

#[test]
fn conformance_dominates() {
    for row in rows("dominates") {
        let got = Pattern::verify_attenuation(&[s(&row["held"])], &[s(&row["requested"])]).is_none();
        assert_eq!(got, row["expect"].as_bool().unwrap(), "dominates/{}", row["name"]);
    }
}

#[test]
fn conformance_compact() {
    for row in rows("compact") {
        assert_eq!(Pattern::compact(&strings(&row["input"])), strings(&row["expect"]), "compact/{}", row["name"]);
    }
}

#[test]
fn conformance_bind() {
    for row in rows("bind") {
        let c = checker(row["strict"].as_bool().unwrap());
        let binding: Binding = row["binding"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), s(v)))
            .collect();
        let got = c.bind_requirements(&single(vec![s(&row["requirement"])]), &binding);
        match row.get("error").and_then(Value::as_str) {
            Some(code) => {
                let actual = match got {
                    Err(BindError::UnboundPlaceholder(_)) => "unbound_placeholder",
                    Err(BindError::InvalidBoundValue(_)) => "invalid_bound_value",
                    Err(BindError::WildcardRequirement(_)) => "wildcard_requirement",
                    Ok(_) => "ok",
                };
                assert_eq!(actual, code, "bind/{}", row["name"]);
            }
            None => {
                let out = got.unwrap_or_else(|e| panic!("bind/{}: {e}", row["name"]));
                assert_eq!(out[0]["bearer"][0], s(&row["expect"]), "bind/{}", row["name"]);
            }
        }
    }
}

#[test]
fn conformance_wildcard_requirements() {
    for row in rows("wildcard_requirements") {
        let got = checker(false).wildcard_requirements(&single(strings(&row["requirements"])));
        assert_eq!(got, strings(&row["expect"]), "wildcard_requirements/{}", row["name"]);
    }
}

#[test]
fn conformance_validate() {
    for row in rows("validate") {
        let input = s(&row["input"]);
        let ent = Pattern::validate_entitlement(&input).err().map(|e| e.reason.as_str().to_string());
        let req = Pattern::validate_requirement(&input).err().map(|e| e.reason.as_str().to_string());
        assert_eq!(ent, row["entitlement"].as_str().map(String::from), "validate/{} entitlement", row["name"]);
        assert_eq!(req, row["requirement"].as_str().map(String::from), "validate/{} requirement", row["name"]);
    }
}

#[test]
fn conformance_encode() {
    for row in rows("encode") {
        let got = encode_resource_name(&s(&row["input"]));
        if row.get("error").and_then(Value::as_bool) == Some(true) {
            assert!(got.is_err(), "encode/{:?}: expected an error, got {got:?}", row["input"]);
        } else {
            assert_eq!(got.ok(), Some(s(&row["expect"])), "encode/{:?}", row["input"]);
        }
    }
}

#[test]
fn conformance_verify_resource() {
    for row in rows("verify_resource") {
        let c = checker(row["strict"].as_bool().unwrap());
        let got = c.verify_resource(
            &bag(strings(&row["held"])),
            &s(&row["resource"]),
            &s(&row["resource_name"]),
            &s(&row["verb"]),
            &vec![],
        );
        assert_eq!(got, row["expect"].as_bool().unwrap(), "verify_resource/{}", row["name"]);
    }
}

#[test]
fn public_predicates_see_contexts() {
    let p = Pattern::parse("vector_stores:{vs}@tags:a:read");
    assert!(p.has_placeholder(), "a context placeholder is a placeholder");
    assert!(p.placeholder().is_none(), "placeholder() still reports the resourceName only");
    let w = Pattern::parse("vector_stores:*@tags:a:read");
    assert!(w.has_wildcard_name(), "a context wildcard is a wildcard name");
    assert!(!w.is_wildcard_name(), "is_wildcard_name() still reports the resourceName only");
}

#[test]
fn conformance_canonical() {
    for row in rows("canonical") {
        assert_eq!(
            is_canonical_resource_name(&s(&row["input"])),
            row["expect"].as_bool().unwrap(),
            "canonical/{:?}",
            row["input"]
        );
    }
}
