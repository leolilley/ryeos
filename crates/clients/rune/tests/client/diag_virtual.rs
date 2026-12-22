use rune::{Cx, El, Env, GrowthSpec, Runtime, ScrollSpec, col, el};

struct S {
    variant: u8,
}

fn rows(variant: u8) -> El {
    let mut r = col().key("rows").w_full();
    if variant >= 3 {
        r = r.pt(8.0).pb(8.0).gap(4.0).px(12.0);
    }
    r.growth(GrowthSpec {
        spring: rune::GROWTH,
        edge: rune::edge::NO_MASK,
    })
    .virtual_rows(
        96,
        30.0,
        |_: &S, i| std::borrow::Cow::Owned(format!("item:{i}")),
        move |_: &S, _| {
            if variant >= 4 {
                el().w_full().child(el().w_full().h(18.0))
            } else {
                el().w_full().h(26.0)
            }
        },
    )
    .virtual_rows_version(1u64)
}

fn view(s: &S, _: &mut Cx<S>) -> El {
    match s.variant {
        0 => col().key("vp").size(300.0, 200.0).scroll(ScrollSpec::default()).child(rows(0)),
        1 | 3 | 4 => col()
            .key("root")
            .size(300.0, 400.0)
            .child(
                col()
                    .key("body")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .child(
                        col()
                            .key("vp")
                            .w_full()
                            .grow(1.0)
                            .min_h(0.0)
                            .scroll(ScrollSpec { stick_bottom: false })
                            .child(rows(s.variant)),
                    ),
            ),
        _ => col()
            .key("root")
            .size(300.0, 400.0)
            .child(
                col()
                    .key("vp")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec { stick_bottom: false })
                    .child(rows(s.variant)),
            ),
    }
}

#[test]
fn diag_virtual_variants() {
    for variant in [0u8, 1, 2, 3, 4] {
        let mut rt = Runtime::new(S { variant }, view, (300.0, 400.0), Env::new(true, 1.0));
        rt.frame(0.0);
        for _ in 0..30 {
            rt.frame(1.0 / 60.0);
        }
        let built = rt
            .elements()
            .iter()
            .filter(|e| e.key.as_deref().is_some_and(|k| k.starts_with("item:")))
            .count();
        let rect = rt
            .elements()
            .iter()
            .find(|e| e.key.as_deref() == Some("rows"))
            .map(|e| e.rect);
        eprintln!("DIAGV variant {variant}: built={built} rows_rect={rect:?}");
    }
    panic!("diag");
}
