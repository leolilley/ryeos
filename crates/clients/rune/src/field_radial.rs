//! A radial group of the field: its declared centre item at the middle of the
//! group's space and every other item on a ring around it, in the order the
//! other layouts sort items (`order`, then id).
//!
//! The ring's points come from the shared [`radial_offsets`], so the web
//! drawing and the tests read the same numbers.

use ryeos_client_base::ui::field::{FieldLayout, RyeosFieldEntityVm, RyeosFieldGroupVm};
use ryeos_client_base::ui::field_layout::radial_offsets;

/// One radial group's items: the centre (absent when a layer hides it) and
/// the ring, sorted.
pub(crate) struct Ring<'a> {
    pub centre: Option<&'a RyeosFieldEntityVm>,
    pub others: Vec<&'a RyeosFieldEntityVm>,
}

impl<'a> Ring<'a> {
    /// The ring of `group` among the `shown` items, or `None` for a group
    /// that is not radial.
    pub(crate) fn of(
        group: &RyeosFieldGroupVm,
        shown: &[&'a RyeosFieldEntityVm],
    ) -> Option<Ring<'a>> {
        if group.layout != FieldLayout::Radial {
            return None;
        }
        let centre_id = group.centre.as_deref();
        let members = shown
            .iter()
            .copied()
            .filter(|entity| entity.group_id.as_deref() == Some(group.id.as_str()));
        let (centre, mut others): (Vec<_>, Vec<_>) =
            members.partition(|entity| Some(entity.id.as_str()) == centre_id);
        others.sort_by(|left, right| {
            left.order
                .unwrap_or(0)
                .cmp(&right.order.unwrap_or(0))
                .then_with(|| left.id.cmp(&right.id))
        });
        Some(Ring {
            centre: centre.into_iter().next(),
            others,
        })
    }

    /// The radius of the ring, and so half the width and height the group
    /// needs around its centre.
    pub(crate) fn radius(&self) -> f32 {
        radial_offsets(self.others.len()).0
    }

    /// Each item's offset from the centre, the centre at the origin.
    pub(crate) fn offsets(&self) -> Vec<(&'a str, [f32; 2])> {
        let mut placed = Vec::new();
        if let Some(centre) = self.centre {
            placed.push((centre.id.as_str(), [0.0, 0.0]));
        }
        let (_, ring) = radial_offsets(self.others.len());
        placed.extend(
            self.others
                .iter()
                .zip(ring)
                .map(|(entity, offset)| (entity.id.as_str(), offset)),
        );
        placed
    }
}
