use super::*;
use crate::routes::response_modes::ResponseModeRegistry;

fn static_route(required_caps: &[&str]) -> RawRouteSpec {
    let mut raw: RawRouteSpec = serde_yaml::from_str(
        "id: ui/index\npath: /ui\nmethods: [GET]\nauth: none\nlimits:\n  body_bytes_max: 0\n\
         response:\n  mode: static\n  status: 200\n  body_b64: aGk=\n  content_type: text/plain\n",
    )
    .expect("a static route parses");
    raw.required_caps = required_caps.iter().map(|c| (*c).to_owned()).collect();
    raw
}

#[test]
fn a_static_route_that_names_no_capability_is_refused_when_the_routes_compile() {
    let errors = match crate::routes::build_route_table(
        &[static_route(&[])],
        &ResponseModeRegistry::with_builtins(std::sync::Arc::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
        )),
    ) {
        Ok(_) => panic!("a static route naming no capability compiled"),
        Err(errors) => errors,
    };
    let text = errors[0].to_string();
    assert!(text.contains("required_caps"), "{text}");
    assert!(text.contains("ryeos.serve.route.ui/index"), "{text}");
}

#[test]
fn a_static_route_that_names_its_capability_compiles() {
    crate::routes::build_route_table(
        &[static_route(&["ryeos.serve.route.ui/index"])],
        &ResponseModeRegistry::with_builtins(std::sync::Arc::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
        )),
    )
    .map(|_| ())
    .expect("a static route naming its capability compiles");
}

#[test]
fn required_caps_refuse_a_blank_or_repeated_name() {
    for caps in [vec![" "], vec!["a.b", "a.b"]] {
        assert!(
            validate_route_caps(&static_route(&caps), true).is_err(),
            "{caps:?}"
        );
    }
}

#[test]
fn a_static_route_answers_only_a_caller_holding_its_capability() {
    let table = crate::routes::build_route_table(
        &[static_route(&["ryeos.serve.route.ui/index"])],
        &ResponseModeRegistry::with_builtins(std::sync::Arc::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
        )),
    )
    .map_err(|_| "compile")
    .unwrap();
    let route = &table.all[0];
    let authorizer = Authorizer::new();

    let mut holder = RoutePrincipal::anonymous("route:ui/index".into(), "none");
    holder.scopes = vec!["ryeos.serve.route.ui/index".into()];
    require_route_caps(&authorizer, route, &holder).expect("the holder is answered");

    let mut other = RoutePrincipal::anonymous("route:ui/index".into(), "none");
    other.scopes = vec!["ryeos.serve.route.ui/assets".into()];
    match require_route_caps(&authorizer, route, &other) {
        Err(RouteDispatchError::Structured { code, status, .. }) => {
            assert_eq!(code, ROUTE_CAPABILITY_MISSING);
            assert_eq!(status, 403);
        }
        other => panic!("expected route_capability_missing, got {other:?}"),
    }
}
