//! The layout a field group names, and the places the radial layout puts its
//! items on.
//!
//! A group's `layout` is a closed word. An unknown word is refused, not read
//! as the default. A `radial` group names the item it is drawn around in
//! `centre`; a group without one, or one naming an item that is not in the
//! group, is refused. Both clients read the same data: the web client places
//! the items with [`radial_offsets`], the terminal draws the same items as a
//! list.

use super::field::FieldLayout;
use crate::layout_table::LAYOUT;

/// The layout a group's word names; no word is the flow layout.
pub(super) fn parse_layout(value: Option<&str>) -> Result<FieldLayout, String> {
    match value {
        None | Some("flow") => Ok(FieldLayout::Flow),
        Some("lanes") => Ok(FieldLayout::Lanes),
        Some("stack") => Ok(FieldLayout::Stack),
        Some("grid") => Ok(FieldLayout::Grid),
        Some("overlay") => Ok(FieldLayout::Overlay),
        Some("radial") => Ok(FieldLayout::Radial),
        Some(other) => Err(format!(
            "field group layout '{other}' is not a known layout"
        )),
    }
}

/// What the projection checks before any item exists: the layout word is
/// known, a radial group names its centre, and no other layout does.
pub(super) fn check_group_layout(
    group: &str,
    layout: Option<&str>,
    centre: Option<&str>,
) -> Result<(), String> {
    let layout = parse_layout(layout).map_err(|error| format!("group '{group}': {error}"))?;
    match (layout, centre) {
        (FieldLayout::Radial, None) => Err(format!(
            "group '{group}' is radial and names no `centre` item"
        )),
        (FieldLayout::Radial, Some("")) => Err(format!("group '{group}' names an empty `centre`")),
        (FieldLayout::Radial, Some(_)) => Ok(()),
        (_, Some(_)) => Err(format!(
            "group '{group}' names a `centre` but its layout is not radial"
        )),
        (_, None) => Ok(()),
    }
}

/// After the items are known: a radial group's centre is one of its items.
pub(super) fn check_centre_member<'a>(
    group: &str,
    layout: FieldLayout,
    centre: Option<&str>,
    mut members: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
    match (layout, centre) {
        (FieldLayout::Radial, Some(centre)) if !members.any(|member| member == centre) => Err(
            format!("group '{group}' names centre '{centre}', which is not one of its items"),
        ),
        _ => Ok(()),
    }
}

/// Where `count` items sit around a centre at the origin, as offsets from it:
/// the first at the top, then clockwise at equal angles. The ring is at least
/// the table's radius and grows so that neighbours keep an item's width
/// between them. The offsets are rounded to one decimal, so the same items
/// in the same order always land on the same points.
pub fn radial_offsets(count: usize) -> (f32, Vec<[f32; 2]>) {
    let field = &LAYOUT.px.field;
    if count == 0 {
        return (field.radial_radius, Vec::new());
    }
    let grown = count as f32 * field.radial_node_width / std::f32::consts::TAU;
    let radius = field.radial_radius.max(grown);
    let round = |value: f32| (value * 10.0).round() / 10.0;
    let offsets = (0..count)
        .map(|index| {
            let angle =
                -std::f32::consts::FRAC_PI_2 + index as f32 * std::f32::consts::TAU / count as f32;
            [round(radius * angle.cos()), round(radius * angle.sin())]
        })
        .collect();
    (radius, offsets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_layout_accepts_its_names_and_refuses_an_unknown_one() {
        for (word, layout) in [
            ("flow", FieldLayout::Flow),
            ("lanes", FieldLayout::Lanes),
            ("stack", FieldLayout::Stack),
            ("grid", FieldLayout::Grid),
            ("overlay", FieldLayout::Overlay),
            ("radial", FieldLayout::Radial),
        ] {
            assert_eq!(parse_layout(Some(word)), Ok(layout), "{word}");
        }
        assert_eq!(parse_layout(None), Ok(FieldLayout::Flow));
        let error = parse_layout(Some("spiral")).unwrap_err();
        assert!(error.contains("'spiral'"), "{error}");
        assert!(parse_layout(Some("Radial")).is_err());
    }

    #[test]
    fn a_radial_group_names_its_centre_and_no_other_group_does() {
        assert!(check_group_layout("g", Some("radial"), Some("hub")).is_ok());
        assert!(
            check_group_layout("g", Some("radial"), None)
                .unwrap_err()
                .contains("names no `centre`")
        );
        assert!(check_group_layout("g", Some("radial"), Some("")).is_err());
        assert!(check_group_layout("g", Some("flow"), Some("hub")).is_err());
        assert!(check_group_layout("g", None, None).is_ok());
        assert!(check_group_layout("g", Some("spiral"), None).is_err());
    }

    #[test]
    fn the_centre_must_be_one_of_the_groups_items() {
        let items = ["a", "hub", "b"];
        assert!(
            check_centre_member("g", FieldLayout::Radial, Some("hub"), items.iter().copied())
                .is_ok()
        );
        assert!(
            check_centre_member(
                "g",
                FieldLayout::Radial,
                Some("gone"),
                items.iter().copied()
            )
            .unwrap_err()
            .contains("'gone'")
        );
        assert!(check_centre_member("g", FieldLayout::Flow, None, items.iter().copied()).is_ok());
    }

    #[test]
    fn five_items_sit_at_the_same_five_points_every_time() {
        let (radius, offsets) = radial_offsets(5);
        assert_eq!(radius, 220.0);
        assert_eq!(
            offsets,
            vec![
                [0.0, -220.0],
                [209.2, -68.0],
                [129.3, 178.0],
                [-129.3, 178.0],
                [-209.2, -68.0],
            ]
        );
        assert_eq!(radial_offsets(5), (radius, offsets));
    }

    #[test]
    fn a_crowded_ring_grows_so_neighbours_keep_an_items_width() {
        let (radius, offsets) = radial_offsets(40);
        assert!(radius > 220.0, "{radius}");
        let [x0, y0] = offsets[0];
        let [x1, y1] = offsets[1];
        let gap = ((x1 - x0).powi(2) + (y1 - y0).powi(2)).sqrt();
        assert!(gap >= 130.0, "neighbours sit {gap} apart");
        assert!(radial_offsets(0).1.is_empty());
    }
}
