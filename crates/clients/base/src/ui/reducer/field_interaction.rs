use serde_json::Value;
use std::collections::BTreeMap;

use super::effect::{RyeOsEffect, RyeOsEffectKind};
use super::event::{FieldStepDirection, RyeOsUiEvent};
use super::model::RyeOsCore;
use crate::ids::RyeOsViewInstanceKey;
use crate::ui::field::{self, FieldCursor, FieldEventRef};
use crate::ui::source_key::{RyeOsSourceChannel, RyeOsSourceInstanceKey};
use crate::view_set::{
    FieldCursorScopeState, FieldCursorState, FieldEventRefState, FieldExpansionState,
    FieldLocalState, FieldPlaybackState, ViewLocalState,
};

impl RyeOsCore {
    pub(crate) fn dispatch_field_event(&mut self, event: RyeOsUiEvent) -> Vec<RyeOsEffect> {
        let instance = match &event {
            RyeOsUiEvent::SetFieldSelection { instance_key, .. }
            | RyeOsUiEvent::MoveFieldSelection { instance_key, .. }
            | RyeOsUiEvent::SetFieldGroupCollapsed { instance_key, .. }
            | RyeOsUiEvent::SetFieldLayerVisible { instance_key, .. }
            | RyeOsUiEvent::SetFieldCursor { instance_key, .. }
            | RyeOsUiEvent::StepFieldCursor { instance_key, .. }
            | RyeOsUiEvent::SetFieldPlayback { instance_key, .. }
            | RyeOsUiEvent::SetFieldQuery { instance_key, .. }
            | RyeOsUiEvent::MoveFieldSearchMatch { instance_key, .. }
            | RyeOsUiEvent::ToggleFieldCompare { instance_key, .. }
            | RyeOsUiEvent::RequestFieldExpansion { instance_key, .. }
            | RyeOsUiEvent::ContinueFieldExpansion { instance_key, .. }
            | RyeOsUiEvent::ClearFieldExpansion { instance_key, .. } => instance_key,
            _ => return Vec::new(),
        };
        if !self
            .presentation
            .as_ref()
            .and_then(|composition| composition.mount(instance))
            .is_some_and(|mount| mount.visible())
        {
            return Vec::new();
        }
        // All admitted field commands below mutate this mount's renderer-local
        // selection, cursor, query, layers, or expansion state. A shared cursor
        // command can also mirror into another mount in its exact scope.
        if self.move_freeze_restricts_instance(instance)
            || (matches!(
                &event,
                RyeOsUiEvent::SetFieldCursor { .. }
                    | RyeOsUiEvent::StepFieldCursor { .. }
                    | RyeOsUiEvent::SetFieldPlayback { .. }
            ) && self.field_cursor_scope_reaches_freeze(instance))
        {
            return Vec::new();
        }
        match event {
            RyeOsUiEvent::SetFieldSelection {
                instance_key,
                entity_id,
            } => self.set_field_selection(instance_key, entity_id),
            RyeOsUiEvent::MoveFieldSelection {
                instance_key,
                delta,
            } => {
                let Some((_view_ref, field)) =
                    super::view_model::field_vm_for_instance(self, &instance_key)
                else {
                    return Vec::new();
                };
                if field.traversal.is_empty() {
                    return Vec::new();
                }
                let current = field
                    .selected
                    .as_ref()
                    .and_then(|selected| field.traversal.iter().position(|id| id == selected))
                    .unwrap_or_default();
                let next = (current as i32 + delta)
                    .clamp(0, field.traversal.len().saturating_sub(1) as i32)
                    as usize;
                self.set_field_selection(instance_key, Some(field.traversal[next].clone()))
            }
            RyeOsUiEvent::SetFieldGroupCollapsed {
                instance_key,
                group_id,
                collapsed,
            } => {
                let valid = super::view_model::field_vm_for_instance(self, &instance_key)
                    .is_some_and(|(_, field)| {
                        field.groups.iter().any(|group| group.id == group_id)
                    });
                if !valid {
                    return Vec::new();
                }
                let Some(local) = self.field_local_mut(&instance_key) else {
                    return Vec::new();
                };
                let changed = if collapsed {
                    local.collapsed_groups.insert(group_id)
                } else {
                    local.collapsed_groups.remove(&group_id)
                };
                if changed {
                    self.bump_generation();
                }
                Vec::new()
            }
            RyeOsUiEvent::SetFieldLayerVisible {
                instance_key,
                layer_id,
                visible,
            } => {
                let valid = super::view_model::field_vm_for_instance(self, &instance_key)
                    .is_some_and(|(_, field)| {
                        field.layers.iter().any(|layer| layer.id == layer_id)
                    });
                if !valid {
                    return Vec::new();
                }
                let Some(local) = self.field_local_mut(&instance_key) else {
                    return Vec::new();
                };
                let changed = if visible {
                    local.hidden_layers.remove(&layer_id)
                } else {
                    local.hidden_layers.insert(layer_id)
                };
                if changed {
                    self.bump_generation();
                }
                Vec::new()
            }
            RyeOsUiEvent::SetFieldCursor {
                instance_key,
                cursor,
            } => self.set_field_cursor(instance_key, cursor, true),
            RyeOsUiEvent::StepFieldCursor {
                instance_key,
                direction,
            } => self.step_field_cursor(instance_key, direction),
            RyeOsUiEvent::SetFieldPlayback {
                instance_key,
                playing,
            } => self.set_field_playback(instance_key, playing),
            RyeOsUiEvent::SetFieldQuery {
                instance_key,
                query,
            } => {
                let Some(local) = self.field_local_mut(&instance_key) else {
                    return Vec::new();
                };
                if local.query == query {
                    return Vec::new();
                }
                local.query = query;
                local.search_match = None;
                self.bump_generation();
                let active = super::view_model::field_vm_for_instance(self, &instance_key)
                    .and_then(|(_, field)| field.search.active_match);
                active.map_or_else(Vec::new, |id| {
                    self.set_field_selection(instance_key, Some(id))
                })
            }
            RyeOsUiEvent::MoveFieldSearchMatch {
                instance_key,
                delta,
            } => {
                let Some((_view_ref, field)) =
                    super::view_model::field_vm_for_instance(self, &instance_key)
                else {
                    return Vec::new();
                };
                if field.search.match_ids.is_empty() {
                    return Vec::new();
                }
                let current = field
                    .search
                    .active_match
                    .as_ref()
                    .and_then(|active| field.search.match_ids.iter().position(|id| id == active))
                    .unwrap_or_default();
                let next = (current as i32 + delta).rem_euclid(field.search.match_ids.len() as i32)
                    as usize;
                let entity_id = field.search.match_ids[next].clone();
                if let Some(local) = self.field_local_mut(&instance_key) {
                    local.search_match = Some(entity_id.clone());
                }
                self.set_field_selection(instance_key, Some(entity_id))
            }
            RyeOsUiEvent::ToggleFieldCompare {
                instance_key,
                entity_id,
            } => {
                let Some((_view_ref, field)) =
                    super::view_model::field_vm_for_instance(self, &instance_key)
                else {
                    return Vec::new();
                };
                if !field::entity_has_comparable_preview(&field, &entity_id) {
                    return Vec::new();
                }
                let Some(local) = self.field_local_mut(&instance_key) else {
                    return Vec::new();
                };
                if let Some(index) = local.compare.iter().position(|id| id == &entity_id) {
                    local.compare.remove(index);
                } else {
                    if let Some(left) = local.compare.first()
                        && !field::entities_have_compatible_previews(&field, left, &entity_id)
                    {
                        return Vec::new();
                    }
                    local.compare.push(entity_id);
                    if local.compare.len() > 2 {
                        local.compare.remove(0);
                    }
                }
                self.bump_generation();
                Vec::new()
            }
            RyeOsUiEvent::RequestFieldExpansion {
                instance_key,
                source,
                root_id,
            } => self.set_field_expansion(instance_key, source, root_id, false, false),
            RyeOsUiEvent::ContinueFieldExpansion {
                instance_key,
                source,
                root_id,
            } => self.set_field_expansion(instance_key, source, root_id, true, false),
            RyeOsUiEvent::ClearFieldExpansion {
                instance_key,
                source,
                root_id,
            } => self.set_field_expansion(instance_key, source, root_id, false, true),
            _ => Vec::new(),
        }
    }

    fn set_field_selection(
        &mut self,
        instance_key: RyeOsViewInstanceKey,
        entity_id: Option<String>,
    ) -> Vec<RyeOsEffect> {
        let Some((_view_ref, field)) =
            super::view_model::field_vm_for_instance(self, &instance_key)
        else {
            return Vec::new();
        };
        let select_intent = match entity_id.as_deref() {
            Some(entity_id) => {
                let Some(entity) = field.entities.iter().find(|entity| entity.id == entity_id)
                else {
                    return Vec::new();
                };
                entity.select_intent.clone()
            }
            None => None,
        };
        let reveal = (!field.search.query.trim().is_empty()
            && field.search.active_match.as_deref() == entity_id.as_deref())
        .then(|| {
            entity_id
                .as_deref()
                .and_then(|entity_id| field.entities.iter().find(|entity| entity.id == entity_id))
        })
        .flatten()
        .map(|entity| {
            let mut groups = Vec::new();
            let mut current = entity.group_id.as_deref();
            let mut seen = std::collections::BTreeSet::new();
            while let Some(group_id) = current {
                if !seen.insert(group_id.to_string()) {
                    break;
                }
                groups.push(group_id.to_string());
                current = field
                    .groups
                    .iter()
                    .find(|group| group.id == group_id)
                    .and_then(|group| group.parent_id.as_deref());
            }
            (groups, entity.layer_ids.clone())
        });
        let Some(local) = self.field_local_mut(&instance_key) else {
            return Vec::new();
        };
        let mut revealed = false;
        if let Some((groups, layers)) = reveal {
            for group in groups {
                revealed |= local.collapsed_groups.remove(&group);
            }
            for layer in layers {
                revealed |= local.hidden_layers.remove(&layer);
            }
        }
        if local.selected == entity_id && !revealed {
            return Vec::new();
        }
        local.selected = entity_id;
        self.bump_generation();
        select_intent.map_or_else(Vec::new, |intent| self.dispatch_intent(intent))
    }

    fn step_field_cursor(
        &mut self,
        instance_key: RyeOsViewInstanceKey,
        direction: FieldStepDirection,
    ) -> Vec<RyeOsEffect> {
        let Some((_view_ref, field)) =
            super::view_model::field_vm_for_instance(self, &instance_key)
        else {
            return Vec::new();
        };
        let cursor = match direction {
            FieldStepDirection::Previous => field.replay.previous,
            FieldStepDirection::Next => field.replay.next,
            FieldStepDirection::Live => {
                return self.set_field_cursor(instance_key, FieldCursorState::Live, false);
            }
        };
        let Some(cursor) = cursor else {
            if let Some(local) = self.field_local_mut(&instance_key) {
                local.playback.playing = false;
            }
            return Vec::new();
        };
        self.set_field_cursor(
            instance_key,
            FieldCursorState::BraidCut {
                anchor: event_ref_state(&cursor),
            },
            false,
        )
    }

    fn set_field_cursor(
        &mut self,
        instance_key: RyeOsViewInstanceKey,
        cursor: FieldCursorState,
        validate_rail: bool,
    ) -> Vec<RyeOsEffect> {
        let Some((view_ref, field)) = super::view_model::field_vm_for_instance(self, &instance_key)
        else {
            return Vec::new();
        };
        if validate_rail
            && let FieldCursorState::BraidCut { anchor } = &cursor
            && !field
                .replay
                .rail
                .iter()
                .any(|entry| event_ref_matches(anchor, &entry.event))
        {
            return Vec::new();
        }
        let channels = cursor_channels(self.binding_for_instance(&instance_key, &view_ref));
        if channels.is_empty() {
            return Vec::new();
        }
        let awaiting = match &cursor {
            FieldCursorState::Live => None,
            FieldCursorState::BraidCut { anchor } => Some(anchor.clone()),
        };
        if let Some((scope_key, members)) = self.sync_field_cursor_scope(&instance_key) {
            let unchanged = self
                .field_cursor_scopes
                .get(&scope_key)
                .is_some_and(|state| state.cursor == cursor && state.playback.awaiting == awaiting);
            if unchanged {
                return Vec::new();
            }
            let (shared_cursor, shared_playback) = {
                let state = self
                    .field_cursor_scopes
                    .get_mut(&scope_key)
                    .expect("synchronized cursor scope exists");
                state.cursor = cursor;
                state.playback.awaiting = awaiting;
                state.pending_source_keys.clear();
                state.generation = state.generation.saturating_add(1);
                (state.cursor.clone(), state.playback.clone())
            };
            self.mirror_field_cursor_scope(&members, &shared_cursor, &shared_playback);
            self.bump_generation();
            let mut effects = Vec::new();
            for (member, member_view_ref, channels) in members {
                for channel in channels {
                    effects.extend(self.refresh_source_channel(
                        member.clone(),
                        &member_view_ref,
                        &channel,
                    ));
                }
            }
            let pending = effects
                .iter()
                .filter_map(|effect| match &effect.kind {
                    RyeOsEffectKind::FetchSource { tile_id, .. } => Some(tile_id.clone()),
                    _ => None,
                })
                .collect();
            if let Some(state) = self.field_cursor_scopes.get_mut(&scope_key) {
                state.pending_source_keys = pending;
                if state.pending_source_keys.is_empty() {
                    state.playback.awaiting = None;
                }
            }
            return effects;
        }
        let Some(local) = self.field_local_mut(&instance_key) else {
            return Vec::new();
        };
        if local.cursor == cursor && local.playback.awaiting == awaiting {
            return Vec::new();
        }
        local.cursor = cursor;
        local.playback.awaiting = awaiting;
        self.bump_generation();
        channels
            .into_iter()
            .flat_map(|channel| {
                self.refresh_source_channel(instance_key.clone(), &view_ref, &channel)
            })
            .collect()
    }

    fn set_field_playback(
        &mut self,
        instance_key: RyeOsViewInstanceKey,
        playing: bool,
    ) -> Vec<RyeOsEffect> {
        let can_play = super::view_model::field_vm_for_instance(self, &instance_key)
            .is_some_and(|(_, field)| field.replay.next.is_some());
        let next = playing && can_play;
        if let Some((scope_key, members)) = self.sync_field_cursor_scope(&instance_key) {
            let changed = {
                let state = self
                    .field_cursor_scopes
                    .get_mut(&scope_key)
                    .expect("synchronized cursor scope exists");
                if state.playback.playing == next {
                    false
                } else {
                    state.playback.playing = next;
                    state.playback.awaiting = None;
                    state.pending_source_keys.clear();
                    state.generation = state.generation.saturating_add(1);
                    true
                }
            };
            if changed {
                let state = self
                    .field_cursor_scopes
                    .get(&scope_key)
                    .expect("synchronized cursor scope exists")
                    .clone();
                self.mirror_field_cursor_scope(&members, &state.cursor, &state.playback);
                self.bump_generation();
            }
            return Vec::new();
        }
        let Some(local) = self.field_local_mut(&instance_key) else {
            return Vec::new();
        };
        if local.playback.playing != next {
            local.playback.playing = next;
            local.playback.awaiting = None;
            self.bump_generation();
        }
        Vec::new()
    }

    fn set_field_expansion(
        &mut self,
        instance_key: RyeOsViewInstanceKey,
        source: String,
        root_id: String,
        continue_existing: bool,
        clear: bool,
    ) -> Vec<RyeOsEffect> {
        let Some((view_ref, field)) = super::view_model::field_vm_for_instance(self, &instance_key)
        else {
            return Vec::new();
        };
        if !field.sources.iter().any(|status| status.name == source)
            || !field.entities.iter().any(|entity| entity.id == root_id)
        {
            return Vec::new();
        }
        let key = format!("{source}\0{root_id}");
        let Some(local) = self.field_local_mut(&instance_key) else {
            return Vec::new();
        };
        if clear {
            if local.expansions.remove(&key).is_none() {
                return Vec::new();
            }
        } else if continue_existing {
            let Some(expansion) = local.expansions.get_mut(&key) else {
                return Vec::new();
            };
            if expansion.continuation_token.is_none() {
                return Vec::new();
            }
        } else {
            if !local.expansions.contains_key(&key) && local.expansions.len() >= 16 {
                return Vec::new();
            }
            local.expansions.entry(key).or_insert(FieldExpansionState {
                max_depth: 2,
                max_entities: 250,
                continuation_token: None,
            });
        }
        self.bump_generation();
        self.refresh_source_channel(instance_key, &view_ref, &source)
    }

    pub(crate) fn advance_field_playback(&mut self) -> Vec<RyeOsEffect> {
        self.step_field_playback().0
    }

    /// Step every playing field one frame; the flag is whether any stepped,
    /// which a tick counts as the view having moved.
    pub(crate) fn step_field_playback(&mut self) -> (Vec<RyeOsEffect>, bool) {
        let mut targets = BTreeMap::new();
        for (instance_key, _) in self.visible_field_instances() {
            if self.move_freeze_restricts_instance(&instance_key)
                || self.field_cursor_scope_reaches_freeze(&instance_key)
            {
                continue;
            }
            if let Some((scope_key, _)) = self.sync_field_cursor_scope(&instance_key) {
                if self
                    .field_cursor_scopes
                    .get(&scope_key)
                    .is_some_and(|state| {
                        state.playback.playing
                            && state.playback.awaiting.is_none()
                            && state.pending_source_keys.is_empty()
                    })
                {
                    targets.entry(scope_key).or_insert(instance_key);
                }
            } else if self
                .field_local_mut(&instance_key)
                .is_some_and(|local| local.playback.playing && local.playback.awaiting.is_none())
            {
                targets.insert(format!("instance:{instance_key}"), instance_key);
            }
        }
        let keys = targets.into_values().collect::<Vec<_>>();
        let stepped = !keys.is_empty();
        let effects = keys
            .into_iter()
            .flat_map(|key| self.step_field_cursor(key, FieldStepDirection::Next))
            .collect();
        (effects, stepped)
    }

    pub(crate) fn settle_field_source(&mut self, source_key: &str, response: &Value) {
        let Some(key) = RyeOsSourceInstanceKey::decode(source_key) else {
            return;
        };
        let RyeOsSourceChannel::Named(channel) = key.channel else {
            return;
        };
        if self.move_freeze_restricts_instance(&key.view_instance) {
            return;
        }
        let document = match field::parse_field_document(response) {
            Ok(document) => document,
            Err(_) => {
                self.stop_field_playback_for_source(source_key);
                return;
            }
        };
        // Data testimony was accepted by the result owner already. A late
        // sibling result must not advance a shared cursor obligation while
        // any exact member is frozen; unrelated local expansions may settle.
        let scoped = if self.field_cursor_scope_reaches_freeze(&key.view_instance) {
            true
        } else if let Some((scope_key, members)) = self.sync_field_cursor_scope(&key.view_instance)
        {
            let settled = self
                .field_cursor_scopes
                .get(&scope_key)
                .is_some_and(|state| cursor_state_matches(&state.cursor, &document.cursor));
            if settled {
                let state = self
                    .field_cursor_scopes
                    .get_mut(&scope_key)
                    .expect("synchronized cursor scope exists");
                if state.pending_source_keys.remove(source_key)
                    && state.pending_source_keys.is_empty()
                {
                    state.playback.awaiting = None;
                    if document.truncated
                        || document
                            .replay
                            .as_ref()
                            .is_none_or(|replay| replay.next.is_none())
                    {
                        state.playback.playing = false;
                    }
                }
                let state = state.clone();
                self.mirror_field_cursor_scope(&members, &state.cursor, &state.playback);
            }
            true
        } else {
            false
        };
        let Some(local) = self.field_local_mut(&key.view_instance) else {
            return;
        };
        if !scoped {
            let settled = cursor_state_matches(&local.cursor, &document.cursor);
            if settled {
                local.playback.awaiting = None;
                if document.truncated
                    || document
                        .replay
                        .as_ref()
                        .is_none_or(|replay| replay.next.is_none())
                {
                    local.playback.playing = false;
                }
            }
        }
        for expansion in &document.expansions {
            let Some(root_id) = expansion.get("root_id").and_then(Value::as_str) else {
                continue;
            };
            let key = format!("{channel}\0{root_id}");
            if let Some(state) = local.expansions.get_mut(&key) {
                state.continuation_token = expansion
                    .get("continuation_token")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
        }
    }

    pub(crate) fn stop_field_playback_for_source(&mut self, source_key: &str) {
        let Some(key) = RyeOsSourceInstanceKey::decode(source_key) else {
            return;
        };
        if self.move_freeze_restricts_instance(&key.view_instance)
            || self.field_cursor_scope_reaches_freeze(&key.view_instance)
        {
            return;
        }
        let RyeOsSourceChannel::Named(channel) = &key.channel else {
            return;
        };
        let Some((view_ref, _)) =
            super::view_model::field_vm_for_instance(self, &key.view_instance)
        else {
            return;
        };
        if !cursor_channels(self.binding_for_instance(&key.view_instance, &view_ref))
            .iter()
            .any(|candidate| candidate == channel)
        {
            return;
        }
        if let Some((scope_key, members)) = self.sync_field_cursor_scope(&key.view_instance) {
            let state = self
                .field_cursor_scopes
                .get_mut(&scope_key)
                .expect("synchronized cursor scope exists");
            state.playback.playing = false;
            state.playback.awaiting = None;
            state.pending_source_keys.clear();
            state.generation = state.generation.saturating_add(1);
            let state = state.clone();
            self.mirror_field_cursor_scope(&members, &state.cursor, &state.playback);
            return;
        }
        let Some(local) = self.field_local_mut(&key.view_instance) else {
            return;
        };
        local.playback.playing = false;
        local.playback.awaiting = None;
    }

    pub(crate) fn clear_field_expansions_for_channel(
        &mut self,
        instance_key: &RyeOsViewInstanceKey,
        channel: &str,
    ) {
        let Some(local) = self.field_local_mut(instance_key) else {
            return;
        };
        let prefix = format!("{channel}\0");
        local.expansions.retain(|key, _| !key.starts_with(&prefix));
    }

    /// A facet transition retargets the field at a different subject. Replay
    /// anchors belong to the prior subject's braid and must be discarded
    /// before the replacement request is resolved; otherwise the first fetch
    /// for the new subject carries an unrelated braid cut and fails.
    pub(crate) fn reset_field_replay_for_subject(&mut self, instance_key: &RyeOsViewInstanceKey) {
        if self.sync_field_cursor_scope(instance_key).is_some() {
            return;
        }
        let Some(local) = self.field_local_mut(instance_key) else {
            return;
        };
        local.cursor = FieldCursorState::Live;
        local.playback = Default::default();
    }

    pub(crate) fn normalize_field_cursor_scopes(&mut self) {
        let instances = self.mounted_field_instances();
        let mut active = std::collections::BTreeSet::new();
        for (instance_key, _) in instances {
            if self.move_freeze_restricts_instance(&instance_key)
                || self.field_cursor_scope_reaches_freeze(&instance_key)
            {
                if let Some(view_ref) = self.view_ref_for_instance(&instance_key)
                    && let Some(scope) = self
                        .binding_for_instance(&instance_key, &view_ref)
                        .and_then(|binding| binding.field_state.as_ref())
                    && let Some(key) =
                        self.field_cursor_scope_storage_key(&instance_key, &scope.cursor_scope.id)
                {
                    active.insert(key);
                }
                continue;
            }
            if let Some((scope_key, _)) = self.sync_field_cursor_scope(&instance_key) {
                active.insert(scope_key);
            }
        }
        self.field_cursor_scopes
            .retain(|scope_key, _| active.contains(scope_key));
    }

    fn sync_field_cursor_scope(
        &mut self,
        instance_key: &RyeOsViewInstanceKey,
    ) -> Option<(String, Vec<(RyeOsViewInstanceKey, String, Vec<String>)>)> {
        // Hold existing shared scope state, including its subject fingerprint,
        // rather than queue a latent reset to be mirrored after a freeze.
        if self.move_freeze_restricts_instance(instance_key)
            || self.field_cursor_scope_reaches_freeze(instance_key)
        {
            return None;
        }
        let view_ref = self.view_ref_for_instance(instance_key)?;
        let scope = self
            .binding_for_instance(instance_key, &view_ref)?
            .field_state
            .as_ref()?
            .cursor_scope
            .clone();
        let scope_key = self.field_cursor_scope_storage_key(instance_key, &scope.id)?;
        let subject_fingerprint = self.field_cursor_subject_fingerprint(instance_key, &scope);
        let members = self
            .mounted_field_instances()
            .into_iter()
            .filter_map(|(member, member_view_ref)| {
                let binding = self.binding_for_instance(&member, &member_view_ref)?;
                let candidate = &binding.field_state.as_ref()?.cursor_scope;
                (candidate == &scope
                    && self
                        .field_cursor_scope_storage_key(&member, &scope.id)
                        .as_ref()
                        == Some(&scope_key))
                .then(|| (member, member_view_ref, cursor_channels(Some(binding))))
            })
            .collect::<Vec<_>>();
        let changed = match self.field_cursor_scopes.get_mut(&scope_key) {
            Some(state) if state.subject_fingerprint != subject_fingerprint => {
                state.cursor = FieldCursorState::Live;
                state.playback = FieldPlaybackState::default();
                state.pending_source_keys.clear();
                state.subject_fingerprint = subject_fingerprint;
                state.generation = state.generation.saturating_add(1);
                true
            }
            Some(_) => false,
            None => {
                self.field_cursor_scopes.insert(
                    scope_key.clone(),
                    FieldCursorScopeState {
                        subject_fingerprint,
                        ..Default::default()
                    },
                );
                true
            }
        };
        if changed {
            let state = self
                .field_cursor_scopes
                .get(&scope_key)
                .expect("cursor scope was inserted")
                .clone();
            self.mirror_field_cursor_scope(&members, &state.cursor, &state.playback);
        }
        Some((scope_key, members))
    }

    /// Read-only scope check before an operator cursor command may mirror
    /// local state into a frozen sibling. Result reconciliation is separate.
    fn field_cursor_scope_reaches_freeze(&self, instance: &RyeOsViewInstanceKey) -> bool {
        let Some(view_ref) = self.view_ref_for_instance(instance) else {
            return false;
        };
        let Some(scope) = self
            .binding_for_instance(instance, &view_ref)
            .and_then(|binding| binding.field_state.as_ref())
            .map(|field| &field.cursor_scope)
        else {
            return false;
        };
        let Some(scope_key) = self.field_cursor_scope_storage_key(instance, &scope.id) else {
            return false;
        };
        self.mounted_field_instances()
            .into_iter()
            .any(|(member, member_view_ref)| {
                self.move_freeze_restricts_instance(&member)
                    && self
                        .binding_for_instance(&member, &member_view_ref)
                        .and_then(|binding| binding.field_state.as_ref())
                        .is_some_and(|field| &field.cursor_scope == scope)
                    && self
                        .field_cursor_scope_storage_key(&member, &scope.id)
                        .as_ref()
                        == Some(&scope_key)
            })
    }

    fn mirror_field_cursor_scope(
        &mut self,
        members: &[(RyeOsViewInstanceKey, String, Vec<String>)],
        cursor: &FieldCursorState,
        playback: &FieldPlaybackState,
    ) {
        for (instance_key, _, _) in members {
            if self.move_freeze_restricts_instance(instance_key) {
                continue;
            }
            if let Some(local) = self.field_local_mut(instance_key) {
                local.cursor = cursor.clone();
                local.playback = playback.clone();
            }
        }
    }

    fn field_cursor_scope_storage_key(
        &self,
        instance: &RyeOsViewInstanceKey,
        scope_id: &str,
    ) -> Option<String> {
        let owner = match self.mount_owner(instance)? {
            crate::ids::UiViewMountOwner::Shared { presentation_id } => {
                format!("shared:{}", presentation_id.as_str())
            }
            crate::ids::UiViewMountOwner::Surface {
                presentation_id,
                surface_instance_id,
            } => format!(
                "surface:{}:{}",
                presentation_id.as_str(),
                surface_instance_id.as_str()
            ),
        };
        let binding = self.binding_attachment_for_instance(instance)?;
        let attachment = match self.selection_attachment_for_instance(instance)? {
            crate::ui::attachment::SelectionAttachment::FollowViewSet { view_set_id } => {
                format!("follow:{}", view_set_id.0)
            }
            crate::ui::attachment::SelectionAttachment::Pinned { fingerprint, .. } => {
                format!("pinned:{fingerprint}")
            }
            crate::ui::attachment::SelectionAttachment::RequiredSubject { .. } => return None,
        };
        Some(format!(
            "{owner}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{attachment}\u{1f}{scope_id}",
            binding.binding_attachment_id, binding.binding_generation, binding.binding_digest
        ))
    }

    fn field_cursor_subject_fingerprint(
        &self,
        instance: &RyeOsViewInstanceKey,
        scope: &super::content::FieldCursorScopeBinding,
    ) -> String {
        let authored = Value::Array(scope.subject.iter().cloned().map(Value::String).collect());
        let resolved = super::content::resolve_params(&authored, |key| {
            self.facet_value_for_instance(instance, key)
        });
        field::source_subject_fingerprint(
            "field_cursor_scope",
            &serde_json::json!({
                "scope": scope.id,
                "subject": scope.subject,
                "resolved": resolved,
            }),
        )
    }

    fn mounted_field_instances(&self) -> Vec<(RyeOsViewInstanceKey, String)> {
        self.mounted_instances()
            .filter_map(|instance| {
                let mount = self.presentation.as_ref()?.mount(&instance)?;
                let view_ref = mount.view_ref();
                self.binding_for_instance(&instance, view_ref)
                    .is_some_and(|binding| binding.widget == "field")
                    .then(|| (instance, view_ref.to_owned()))
            })
            .collect()
    }

    /// Playback advances only exact visible mounts. Hidden/inactive mounts
    /// retain state and membership without generating background work.
    fn visible_field_instances(&self) -> Vec<(RyeOsViewInstanceKey, String)> {
        self.mounted_field_instances()
            .into_iter()
            .filter(|(instance, _)| {
                self.presentation
                    .as_ref()
                    .and_then(|composition| composition.mount(instance))
                    .is_some_and(|mount| mount.visible())
            })
            .collect()
    }

    fn view_ref_for_instance(&self, instance_key: &RyeOsViewInstanceKey) -> Option<String> {
        self.mounted_view_ref(instance_key).map(str::to_string)
    }

    /// Diff the complete projected field after one named source is accepted.
    /// The snapshot covers every still-mounted channel, so refreshing one
    /// source cannot manufacture exits for facts owned by another source.
    pub(crate) fn note_field_semantic_changes(&mut self, source_key: &str) {
        let Some(key) = RyeOsSourceInstanceKey::decode(source_key) else {
            return;
        };
        if !matches!(key.channel, RyeOsSourceChannel::Named(_)) {
            return;
        }
        // Invalid field payloads degrade through the VM warning path but must
        // not erase the last good semantic snapshot or invent mass exits.
        if self
            .data
            .sources
            .get(source_key)
            .is_none_or(|value| field::parse_field_document(value).is_err())
        {
            return;
        }
        let Some((_view_ref, vm)) =
            super::view_model::field_vm_for_instance(self, &key.view_instance)
        else {
            return;
        };
        if vm.structural_revision.is_empty() {
            return;
        }
        let current = field::semantic_fingerprints(&vm);
        let now_ms = self.runtime.now_ms;
        let Some(local) = self.field_local_mut(&key.view_instance) else {
            return;
        };
        let prior = std::mem::replace(&mut local.change_fingerprints, current.clone());
        let keys = prior
            .keys()
            .chain(current.keys())
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let mut changed = false;
        for key in keys {
            let before = prior.get(&key);
            let after = current.get(&key);
            let kind = match (before, after) {
                (None, Some(after)) if after.fact_kind == "relation" => "relation_added",
                (None, Some(_)) => "entered",
                (Some(before), None) if before.fact_kind == "relation" => "relation_removed",
                (Some(_), None) => "exited",
                (Some(before), Some(after)) if before.status != after.status => "status_changed",
                (Some(before), Some(after)) if before.fingerprint != after.fingerprint => "updated",
                _ => continue,
            };
            let target = after.or(before).expect("one side exists");
            let removed_entity = after.is_none() && target.fact_kind == "entity";
            local.changes.insert(
                key,
                crate::view_set::FieldChangeState {
                    id: target.id.clone(),
                    kind: kind.to_string(),
                    at_ms: now_ms,
                    tone: after.or(before).and_then(|fact| fact.tone.clone()),
                    prior_fingerprint: before.map(|fact| fact.fingerprint.clone()),
                    fingerprint: after.map(|fact| fact.fingerprint.clone()),
                    tombstone_label: removed_entity.then(|| target.label.clone()).flatten(),
                    tombstone_traits: removed_entity.then(|| target.traits.clone()),
                },
            );
            changed = true;
        }
        if local.changes.len() > 512 {
            let mut oldest = local
                .changes
                .iter()
                .map(|(key, change)| (change.at_ms, key.clone()))
                .collect::<Vec<_>>();
            oldest.sort();
            for (_, key) in oldest.into_iter().take(local.changes.len() - 512) {
                local.changes.remove(&key);
            }
        }
        if changed {
            self.bump_activity_pulse(0.35);
        }
    }

    pub(crate) fn expire_field_changes(&mut self, now_ms: u64) {
        fn expire(local: &mut ViewLocalState, now_ms: u64) {
            let ViewLocalState::Field(field) = local else {
                return;
            };
            field
                .changes
                .retain(|_, change| now_ms.saturating_sub(change.at_ms) <= 2_000);
        }
        for instance in self.mounted_instances().collect::<Vec<_>>() {
            if let Some(local) = self.mounted_local_state_mut(&instance) {
                expire(local, now_ms);
            }
        }
    }

    fn field_local_mut(
        &mut self,
        instance_key: &RyeOsViewInstanceKey,
    ) -> Option<&mut FieldLocalState> {
        let local = self.mounted_local_state_mut(instance_key)?;
        match local {
            ViewLocalState::Field(local) => Some(local),
            _ => None,
        }
    }
}

fn cursor_channels(binding: Option<&super::content::ViewBinding>) -> Vec<String> {
    binding
        .into_iter()
        .flat_map(|binding| binding.sources.iter())
        .filter(|(_, source)| contains_string(&source.params, "@field:cursor"))
        .map(|(channel, _)| channel.clone())
        .collect()
}

fn contains_string(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(value) => value == needle,
        Value::Array(values) => values.iter().any(|value| contains_string(value, needle)),
        Value::Object(values) => values.values().any(|value| contains_string(value, needle)),
        _ => false,
    }
}

fn event_ref_state(event: &FieldEventRef) -> FieldEventRefState {
    FieldEventRefState {
        chain_root_id: event.chain_root_id.clone(),
        chain_seq: event.chain_seq,
        event_hash: event.event_hash.clone(),
    }
}

fn event_ref_matches(state: &FieldEventRefState, event: &FieldEventRef) -> bool {
    state.chain_root_id == event.chain_root_id
        && state.chain_seq == event.chain_seq
        && state.event_hash == event.event_hash
}

fn cursor_state_matches(state: &FieldCursorState, cursor: &FieldCursor) -> bool {
    match (state, cursor) {
        (FieldCursorState::Live, FieldCursor::Live) => true,
        (
            FieldCursorState::BraidCut { anchor },
            FieldCursor::BraidCut {
                anchor: document_anchor,
                ..
            },
        ) => event_ref_matches(anchor, document_anchor),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::effect::{RyeOsEffectKind, RyeOsEffectResult, RyeOsEffectResultKind};
    use crate::ui::event::RyeOsEvent;
    use crate::ui::model::BrowserViewport;
    use crate::ui::reducer::test_support::FIXTURE_PRESENTATION_ID;
    use crate::ui::reducer::test_support::{
        active_selection, core_for_presentation, session_with_surface,
    };

    fn source_request(
        effect: &crate::ui::effect::RyeOsEffect,
    ) -> Option<(&str, &str, &str, &Value)> {
        let RyeOsEffectKind::FetchSource {
            tile_id, request, ..
        } = &effect.kind
        else {
            return None;
        };
        let crate::ui::binding::UiBindingCoordinate::Source { view_ref, channel } =
            &request.coordinate
        else {
            return None;
        };
        let crate::ui::binding::UiBindingPayload::SourceParameters { params } = &request.payload
        else {
            return None;
        };
        Some((
            tile_id.as_str(),
            view_ref.as_str(),
            channel.as_str(),
            params,
        ))
    }

    fn facts(source: &str) -> Value {
        serde_json::json!({
            "schema_version": crate::ui::field::FIELD_FACTS_SCHEMA,
            "source": source,
            "subject": { "kind": "project", "id": "project:test" },
            "revision": format!("revision:{source}"),
            "cursor": { "mode": "live" },
            "truncated": false,
            "entities": [
                {
                    "id": "run:one", "kind": "run", "label": "one", "status": "running",
                    "attributes": { "thread": { "id": "T-one", "facets": {} } },
                    "provenance": { "source_ref": "service:project", "source_revision": "revision:project", "evidence": [] }
                },
                {
                    "id": "run:two", "kind": "run", "label": "two", "status": "completed",
                    "attributes": { "thread": { "id": "T-two", "facets": {} } },
                    "provenance": { "source_ref": "service:project", "source_revision": "revision:project", "evidence": [] }
                }
            ],
            "relations": [], "previews": [], "metrics": [], "expansions": [], "warnings": []
        })
    }

    fn core() -> RyeOsCore {
        let mut core = core_for_presentation(
            session_with_surface(serde_json::json!({
                "name": "field-test",
                "tiles": ["view:test/field"],
                "views": {
                    "view:test/field": {
                        "widget": "field",
                        "sources": {
                            "project": { "ref": "service:project" },
                            "execution": {
                                "ref": "service:execution",
                                "params": {
                                    "thread_id": "@facet:selection.thread_id",
                                    "cursor": "@field:cursor"
                                }
                            }
                        },
                        "projections": {
                            "schema_version": "ryeos.ui.field.projection.v1",
                            "groups": [{ "id": "runs", "label": "Runs" }],
                            "layers": [{ "id": "live", "label": "Live" }],
                            "entity_rules": [{
                                "match": { "kind": "run" },
                                "set": { "group": "runs", "layer": "live" }
                            }]
                        },
                        "selection": { "change": "select", "activate": "select" },
                        "affordances": [{
                            "id": "select",
                            "invoke": {
                                "plane": "ui",
                                "facet": "selection",
                                "value": {
                                    "thread_id": "{record.attributes.thread.id}",
                                    "entity_id": "{record.id}"
                                }
                            }
                        }]
                    }
                }
            })),
            FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        let tile = core.active_view_set().unwrap().focused_tile;
        crate::ui::reducer::test_support::focus_tile(&mut core, tile);
        core
    }

    fn shared_cursor_core() -> RyeOsCore {
        let field_view = |service: &str| {
            serde_json::json!({
                "widget": "field",
                "sources": {
                    "execution": {
                        "ref": service,
                        "params": {
                            "thread_id": "@facet:selection.thread_id",
                            "definition_digest": "@facet:selection.definition_digest",
                            "cursor": "@field:cursor"
                        }
                    }
                },
                "field_state": {
                    "cursor_scope": {
                        "id": "solve-replay",
                        "subject": [
                            "@facet:selection.thread_id",
                            "@facet:selection.definition_digest"
                        ]
                    }
                },
                "projections": {
                    "schema_version": "ryeos.ui.field.projection.v1",
                    "groups": [], "layers": [], "entity_rules": []
                }
            })
        };
        let mut core = core_for_presentation(
            session_with_surface(serde_json::json!({
                "name": "shared-field-test",
                "tiles": ["view:test/solve", "view:test/board"],
                "views": {
                    "view:test/solve": field_view("service:solve"),
                    "view:test/board": field_view("service:board")
                }
            })),
            FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        let tile = core.active_view_set().unwrap().focused_tile;
        crate::ui::reducer::test_support::focus_tile(&mut core, tile);
        core
    }

    #[test]
    fn late_sibling_field_results_cannot_mirror_into_frozen_local_state() {
        use crate::ui::admission_operation::{
            UiPreparedPresentationOperation, UiPreparedPresentationOperationBody,
        };
        use crate::ui::transfer_export::{
            UiTransferExport, UiTransferExportContent, UiTransferExportMode,
        };
        use ryeos_ui_presentation_contract::transfer::{TransferIdentity, TransferSeat};
        let mut core = shared_cursor_core();
        let instances = core
            .active_view_set()
            .unwrap()
            .tiles
            .values()
            .map(|tile| tile.instance_key.clone())
            .collect::<Vec<_>>();
        assert_eq!(instances.len(), 2);
        core.normalize_mounted_local_states();
        core.sync_field_cursor_scope(&instances[0]).unwrap();
        core.field_local_mut(&instances[0])
            .unwrap()
            .playback
            .playing = true;
        let before =
            serde_json::to_value(core.mounted_local_state(&instances[0]).unwrap()).unwrap();
        let root = core.presentation.as_ref().unwrap().root_binding().clone();
        let seat = TransferSeat {
            presentation_id: "fixture".into(),
            thread_id: "thread".into(),
            chain_root_id: "root".into(),
            producer_incarnation: "ab".repeat(32),
            revision: 0,
        };
        // Guard-owner fixture only: this is not admitted freeze evidence.
        let request = crate::ui::transfer_freeze::UiMoveFreezeRequest {
            schema: 1,
            operation_id: "guard".into(),
            transfer: TransferIdentity {
                operation_id: "transfer".into(),
                source: seat.clone(),
                destination: seat,
                export_digest: "cd".repeat(32),
            },
            root_binding: root.clone(),
            export: UiTransferExport {
                schema: 1,
                mode: UiTransferExportMode::Move,
                content: UiTransferExportContent::ViewSets {
                    active_set: None,
                    sets: vec![],
                },
            },
            instances: vec![instances[0].clone()],
            view_sets: vec![],
        };
        core.seat.append(
            crate::ui::seat::SeatEventKind::PresentationOperationPrepared(
                UiPreparedPresentationOperation {
                    schema: 2,
                    operation_id: "guard".into(),
                    producer: crate::ui::binding::UiPresentationProducer {
                        presentation_id: "fixture".into(),
                        thread_id: "thread".into(),
                        producer_incarnation: "ab".repeat(32),
                    },
                    prepared_engine_seq: 0,
                    root_binding: root,
                    body: UiPreparedPresentationOperationBody::MoveFreeze { request },
                    request_bounds: crate::ui::binding::UiBindingRequestBounds {
                        max_request_bytes: 65536,
                        max_input_bytes: 65536,
                        max_seat_append_bytes: 65536,
                    },
                },
            ),
        );
        assert!(core.field_cursor_scope_reaches_freeze(&instances[1]));
        let key = RyeOsSourceInstanceKey::named(instances[1].clone(), "execution").encode();
        core.settle_field_source(&key, &replay_facts("execution"));
        core.stop_field_playback_for_source(&key);
        core.normalize_field_cursor_scopes();
        assert_eq!(
            serde_json::to_value(core.mounted_local_state(&instances[0]).unwrap()).unwrap(),
            before
        );
        assert_eq!(
            core.field_cursor_scopes.len(),
            1,
            "normalization retains the held scope"
        );
    }

    fn two_set_shared_cursor_core() -> RyeOsCore {
        let mut core = core_for_presentation(
            session_with_surface(serde_json::json!({
                "name": "two-set-field-test",
                "view_sets": [
                    {"schema":2,"id":"one", "title":"One", "root":{"type":"group", "views":["view:test/field"], "active":0}},
                    {"schema":2,"id":"two", "title":"Two", "root":{"type":"group", "views":["view:test/field"], "active":0}}
                ],
                "views": {
                    "view:test/field": {
                        "widget": "field",
                        "sources": {"execution": {
                            "ref": "service:execution",
                            "params": {
                                "thread_id": "@facet:selection.thread_id",
                                "cursor": "@field:cursor"
                            }
                        }},
                        "field_state": {"cursor_scope": {
                            "id": "shared-authored-id",
                            "subject": ["@facet:selection.thread_id"]
                        }},
                        "projections": {
                            "schema_version": "ryeos.ui.field.projection.v1",
                            "groups": [], "layers": [], "entity_rules": []
                        }
                    }
                }
            })),
            FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        let tile = core.active_view_set().unwrap().focused_tile;
        crate::ui::reducer::test_support::focus_tile(&mut core, tile);
        core
    }

    fn replay_facts(source: &str) -> Value {
        let mut value = facts(source);
        value["entities"] = Value::Array(Vec::new());
        value["replay"] = serde_json::json!({
            "capability": "braid_cut_v1",
            "previous": null,
            "next": {
                "chain_root_id": "T-selected",
                "chain_seq": 8,
                "event_hash": "8".repeat(64)
            },
            "live_head": {
                "chain_root_id": "T-selected",
                "chain_seq": 9,
                "event_hash": "9".repeat(64)
            }
        });
        value
    }

    #[test]
    fn signed_cursor_scope_fans_out_and_subject_changes_never_resurrect_old_cuts() {
        let mut core = shared_cursor_core();
        let selection_key =
            crate::ui::seat::selection_facet_key(core.active_view_set().unwrap().id);
        core.seat.append_facet(
            selection_key.clone(),
            serde_json::json!({
                "thread_id": "T-selected",
                "definition_digest": "a".repeat(64),
            }),
        );
        let initial = core.initial_effects();
        let source_effects = initial
            .iter()
            .filter(|effect| matches!(effect.kind, RyeOsEffectKind::FetchSource { .. }))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(source_effects.len(), 2);
        for effect in source_effects {
            let source = source_request(&effect).unwrap().2.to_string();
            core.dispatch(RyeOsEvent::EffectResult {
                result: RyeOsEffectResult {
                    id: effect.id,
                    ok: true,
                    kind: RyeOsEffectResultKind::SourceData,
                    data: Some(replay_facts(&source)),
                    error: None,
                },
            });
        }

        let instances = core
            .active_view_set()
            .unwrap()
            .tile_ids()
            .into_iter()
            .map(|tile_id| {
                core.active_view_set().unwrap().tiles[&tile_id]
                    .instance_key
                    .clone()
            })
            .collect::<Vec<_>>();
        assert_eq!(instances.len(), 2);
        let cut = FieldCursorState::BraidCut {
            anchor: FieldEventRefState {
                chain_root_id: "T-selected".to_string(),
                chain_seq: 7,
                event_hash: "7".repeat(64),
            },
        };
        let effects = core.set_field_cursor(instances[0].clone(), cut.clone(), false);
        let cursor_fetches = effects
            .iter()
            .filter(|effect| {
                source_request(effect)
                    .is_some_and(|(_, _, _, params)| params["cursor"]["mode"] == "braid_cut")
            })
            .count();
        assert_eq!(cursor_fetches, 2);
        for instance in &instances {
            assert_eq!(core.field_local_mut(instance).unwrap().cursor, cut);
        }
        assert_eq!(core.field_cursor_scopes.len(), 1);
        let scope = core.field_cursor_scopes.values().next().unwrap();
        assert_eq!(scope.pending_source_keys.len(), 2);
        let cut_generation = scope.generation;

        for effect in effects {
            let Some((_, _, source, _)) = source_request(&effect) else {
                continue;
            };
            let mut data = replay_facts(source);
            data["cursor"] = serde_json::json!({
                "mode": "braid_cut",
                "anchor": {
                    "chain_root_id": "T-selected",
                    "chain_seq": 7,
                    "event_hash": "7".repeat(64)
                },
                "through_chain_seq": 7,
                "outside_cut": []
            });
            core.dispatch(RyeOsEvent::EffectResult {
                result: RyeOsEffectResult {
                    id: effect.id,
                    ok: true,
                    kind: RyeOsEffectResultKind::SourceData,
                    data: Some(data),
                    error: None,
                },
            });
        }
        assert!(
            core.field_cursor_scopes
                .values()
                .next()
                .unwrap()
                .pending_source_keys
                .is_empty()
        );
        core.set_field_playback(instances[1].clone(), true);
        assert!(
            core.field_cursor_scopes
                .values()
                .next()
                .unwrap()
                .playback
                .playing
        );
        for instance in &instances {
            assert!(core.field_local_mut(instance).unwrap().playback.playing);
        }

        core.seat.append_facet(
            selection_key.clone(),
            serde_json::json!({
                "thread_id": "T-other",
                "definition_digest": "b".repeat(64),
            }),
        );
        let switched = core.effects_for_facet("selection");
        assert_eq!(
            switched
                .iter()
                .filter(|effect| {
                    source_request(effect)
                        .is_some_and(|(_, _, _, params)| params["cursor"]["mode"] == "live")
                })
                .count(),
            2
        );
        let scope = core.field_cursor_scopes.values().next().unwrap();
        assert_eq!(scope.cursor, FieldCursorState::Live);
        assert!(!scope.playback.playing);
        assert!(scope.generation > cut_generation);
        for instance in &instances {
            assert_eq!(
                core.field_local_mut(instance).unwrap().cursor,
                FieldCursorState::Live
            );
        }

        core.seat.append_facet(
            selection_key,
            serde_json::json!({
                "thread_id": "T-selected",
                "definition_digest": "a".repeat(64),
            }),
        );
        core.effects_for_facet("selection");
        assert_eq!(
            core.field_cursor_scopes.values().next().unwrap().cursor,
            FieldCursorState::Live,
            "returning to an old subject cannot resurrect its prior cut"
        );
    }

    #[test]
    fn identical_scope_ids_in_different_view_sets_never_alias_selection_or_cursor() {
        let mut core = two_set_shared_cursor_core();
        let first_set = core.active_surface_view_sets().unwrap()[0].id;
        let second_set = core.active_surface_view_sets().unwrap()[1].id;
        core.seat.append_facet(
            crate::ui::seat::selection_facet_key(first_set),
            serde_json::json!({"thread_id": "T-one"}),
        );
        core.seat.append_facet(
            crate::ui::seat::selection_facet_key(second_set),
            serde_json::json!({"thread_id": "T-two"}),
        );

        let first_instance = core.active_surface_view_sets().unwrap()[0]
            .tiles
            .values()
            .next()
            .unwrap()
            .instance_key
            .clone();
        let second_instance = core.active_surface_view_sets().unwrap()[1]
            .tiles
            .values()
            .next()
            .unwrap()
            .instance_key
            .clone();

        {
            let id = core.active_surface_view_sets().unwrap()[0].id;
            core.active_surface_mut()
                .unwrap()
                .select_view_set(id)
                .unwrap();
        }
        let (first_key, first_members) = core.sync_field_cursor_scope(&first_instance).unwrap();
        assert_eq!(first_members.len(), 1);
        let cut = FieldCursorState::BraidCut {
            anchor: FieldEventRefState {
                chain_root_id: "T-one".to_string(),
                chain_seq: 7,
                event_hash: "1".repeat(64),
            },
        };
        core.field_cursor_scopes.get_mut(&first_key).unwrap().cursor = cut.clone();

        {
            let id = core.active_surface_view_sets().unwrap()[1].id;
            core.active_surface_mut()
                .unwrap()
                .select_view_set(id)
                .unwrap();
        }
        let (second_key, second_members) = core.sync_field_cursor_scope(&second_instance).unwrap();
        assert_eq!(second_members.len(), 1);
        assert_ne!(
            first_key, second_key,
            "the attachment identity must qualify the signed scope id"
        );
        assert_ne!(
            core.field_cursor_scopes[&first_key].subject_fingerprint,
            core.field_cursor_scopes[&second_key].subject_fingerprint,
            "each scope subject must resolve through its own view-set selection"
        );
        assert_eq!(
            core.field_cursor_scopes[&second_key].cursor,
            FieldCursorState::Live,
            "opening the same signed scope in another set must not inherit a cut"
        );

        {
            let id = core.active_surface_view_sets().unwrap()[0].id;
            core.active_surface_mut()
                .unwrap()
                .select_view_set(id)
                .unwrap();
        }
        let (resynced_key, _) = core.sync_field_cursor_scope(&first_instance).unwrap();
        assert_eq!(resynced_key, first_key);
        assert_eq!(core.field_cursor_scopes[&first_key].cursor, cut);
        assert_eq!(core.field_cursor_scopes.len(), 2);
    }

    #[test]
    fn inactive_cross_set_follower_resets_replay_and_expansions_by_retained_instance() {
        let mut core = two_set_shared_cursor_core();
        let owner = core.active_surface_view_sets().unwrap()[0].id;
        let follower = core.active_surface_view_sets().unwrap()[1]
            .tiles
            .values()
            .next()
            .unwrap()
            .instance_key
            .clone();
        core.selection_attachments.insert(
            follower.clone(),
            crate::ui::attachment::SelectionAttachment::FollowViewSet { view_set_id: owner },
        );
        {
            let id = core.active_surface_view_sets().unwrap()[1].id;
            core.active_surface_mut()
                .unwrap()
                .select_view_set(id)
                .unwrap();
        }
        core.normalize_mounted_local_states();
        let local = core.field_local_mut(&follower).unwrap();
        local.cursor = FieldCursorState::BraidCut {
            anchor: FieldEventRefState {
                chain_root_id: "T-old".into(),
                chain_seq: 4,
                event_hash: "4".repeat(64),
            },
        };
        local.playback.playing = true;
        local.expansions.insert(
            "execution\0root".into(),
            FieldExpansionState {
                max_depth: 2,
                max_entities: 100,
                continuation_token: Some("old".into()),
            },
        );

        {
            let id = core.active_surface_view_sets().unwrap()[0].id;
            core.active_surface_mut()
                .unwrap()
                .select_view_set(id)
                .unwrap();
        }
        core.seat.append_facet(
            crate::ui::seat::selection_facet_key(owner),
            serde_json::json!({"thread_id":"T-new","definition_digest":"new-definition"}),
        );
        core.reset_field_replay_for_subject(&follower);
        core.clear_field_expansions_for_channel(&follower, "execution");

        let local = core.field_local_mut(&follower).unwrap();
        assert_eq!(local.cursor, FieldCursorState::Live);
        assert!(!local.playback.playing);
        assert!(local.expansions.is_empty());
        let (_, members) = core.sync_field_cursor_scope(&follower).unwrap();
        assert_eq!(
            members.len(),
            2,
            "same attachment coordinate links retained instances across sets"
        );
    }

    #[test]
    fn field_selection_writes_declared_facet_and_refreshes_only_dependent_channel() {
        let mut core = core();
        let effects = core.initial_effects();
        let project = effects
            .iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "project")
            })
            .expect("project source fetches without a selection")
            .clone();
        assert!(!effects.iter().any(|effect| {
            source_request(effect).is_some_and(|(_, _, channel, _)| channel == "execution")
        }));
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: project.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(facts("project")),
                error: None,
            },
        });
        let instance_key = core
            .active_view_set()
            .unwrap()
            .tiles
            .values()
            .next()
            .expect("field tile")
            .instance_key
            .clone();
        let project_key =
            crate::ui::source_key::RyeOsSourceInstanceKey::named(instance_key.clone(), "project")
                .encode();
        assert_eq!(
            core.data
                .field_sources
                .get(&project_key)
                .and_then(|parsed| parsed.as_ref().ok())
                .map(|document| document.revision.as_str()),
            Some("revision:project")
        );

        let effects = core.dispatch(RyeOsEvent::Ui {
            event: RyeOsUiEvent::SetFieldSelection {
                instance_key: instance_key.clone(),
                entity_id: Some("run:two".to_string()),
            },
        });
        let selection = active_selection(&core);
        assert_eq!(selection["thread_id"], "T-two");
        assert_eq!(selection["entity_id"], "run:two");
        assert!(
            effects
                .iter()
                .any(|effect| source_request(effect).is_some_and(
                    |(_, _, channel, params)| channel == "execution"
                        && params["thread_id"] == "T-two"
                        && params["cursor"]["mode"] == "live"
                ))
        );
        assert!(!effects.iter().any(|effect| {
            source_request(effect).is_some_and(|(_, _, channel, _)| channel == "project")
        }));
        let first_execution = effects
            .iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "execution")
            })
            .unwrap()
            .clone();
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: first_execution.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(facts("execution")),
                error: None,
            },
        });
        let execution_key =
            crate::ui::source_key::RyeOsSourceInstanceKey::named(instance_key.clone(), "execution")
                .encode();
        assert!(core.data.field_sources.contains_key(&execution_key));
        let (_, selected_vm) =
            super::super::view_model::field_vm_for_instance(&core, &instance_key).unwrap();
        let project_subject = selected_vm
            .sources
            .iter()
            .find(|source| source.name == "project")
            .and_then(|source| source.subject_fingerprint.clone())
            .unwrap();
        let first_execution_subject = selected_vm
            .sources
            .iter()
            .find(|source| source.name == "execution")
            .and_then(|source| source.subject_fingerprint.clone())
            .unwrap();

        {
            let local = core.field_local_mut(&instance_key).unwrap();
            local.cursor = FieldCursorState::BraidCut {
                anchor: FieldEventRefState {
                    chain_root_id: "chain:T-two".to_string(),
                    chain_seq: 7,
                    event_hash: "event:T-two:7".to_string(),
                },
            };
            local.playback.playing = true;
            local.playback.awaiting = Some(FieldEventRefState {
                chain_root_id: "chain:T-two".to_string(),
                chain_seq: 8,
                event_hash: "event:T-two:8".to_string(),
            });
            local.expansions.insert(
                "execution\0run:two".to_string(),
                FieldExpansionState {
                    max_depth: 2,
                    max_entities: 32,
                    continuation_token: Some("next:T-two".to_string()),
                },
            );
        }

        let effects = core.dispatch(RyeOsEvent::Ui {
            event: RyeOsUiEvent::MoveFieldSelection {
                instance_key: instance_key.clone(),
                delta: -1,
            },
        });
        assert_eq!(active_selection(&core)["thread_id"], "T-one");
        assert!(effects.iter().any(|effect| {
            source_request(effect).is_some_and(|(_, _, _, params)| {
                params["thread_id"] == "T-one" && params["cursor"]["mode"] == "live"
            })
        }));
        let local = core.field_local_mut(&instance_key).unwrap();
        assert_eq!(local.cursor, FieldCursorState::Live);
        assert_eq!(local.playback, Default::default());
        assert!(local.expansions.is_empty());
        assert!(
            !core.data.field_sources.contains_key(&execution_key),
            "a subject change must evict the parsed document before the replacement settles"
        );
        let (_, moved_vm) =
            super::super::view_model::field_vm_for_instance(&core, &instance_key).unwrap();
        assert_eq!(
            moved_vm
                .sources
                .iter()
                .find(|source| source.name == "project")
                .and_then(|source| source.subject_fingerprint.as_ref()),
            Some(&project_subject)
        );
        assert_ne!(
            moved_vm
                .sources
                .iter()
                .find(|source| source.name == "execution")
                .and_then(|source| source.subject_fingerprint.as_ref()),
            Some(&first_execution_subject)
        );
    }

    #[test]
    fn arc_shaped_record_selection_rebinds_solve_view_without_stale_subject() {
        // Representative ordinary ARC source contracts, not an actual run,
        // project admission, signed publication or execution qualification.
        let mut core = core_for_presentation(
            session_with_surface(serde_json::json!({
                "name": "arc-shaped-selection",
                "tiles": ["view:test/list", "view:test/solve"],
                "views": {
                    "view:test/list": {
                        "widget": "field",
                        "sources": {"records": {"ref": "service:ui/ryeos-ui/field/runs", "params": {
                            "item_ref":"graph:arc3/solve/game_solver", "limit":200
                        }}},
                        "projections": {"schema_version": "ryeos.ui.field.projection.v1", "groups": [], "layers": [], "entity_rules": []},
                        "selection": {"change": "select", "activate": "select"},
                        "affordances": [{"id": "select", "invoke": {
                            "plane": "ui", "facet": "selection", "value": {
                                "thread_id": "{record.attributes.thread_id}",
                                "definition_digest": "{record.attributes.definition_digest}",
                                "game": "{record.attributes.game}",
                                "entity_id": "{record.id}"
                            }
                        }}]
                    },
                    "view:test/solve": {
                        "widget": "field",
                        "sources": {"solve": {"ref": "service:ui/ryeos-ui/field/execution", "params": {
                            "thread_id": "@facet:selection.thread_id",
                            "cursor": "@field:cursor", "max_depth":32, "max_nodes":1000
                        }}, "definition":{"ref":"service:ui/ryeos-ui/field/definition", "params": {
                            "thread_id":"@facet:selection.thread_id"
                        }}},
                        "field_state": {"cursor_scope": {"id": "solve-replay", "subject": [
                            "@facet:selection.thread_id",
                            "@facet:selection.definition_digest"
                        ]}},
                        "projections": {"schema_version": "ryeos.ui.field.projection.v1", "groups": [], "layers": [], "entity_rules": []}
                    }
                }
            })),
            FIXTURE_PRESENTATION_ID,
            BrowserViewport::default(),
            0,
        );
        let records = core
            .initial_effects()
            .into_iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, view, channel, _)| {
                    view == "view:test/list" && channel == "records"
                })
            })
            .expect("record source fetch");
        let mut data = facts("records");
        data["entities"] = serde_json::json!([
            {"id":"solve:one","kind":"solve","label":"one","attributes":{
                "thread_id":"T-one","definition_digest":"digest-one","game":"game-one"
            },"provenance":{"source_ref":"service:ui/ryeos-ui/field/runs","source_revision":"revision:records","evidence":[]}},
            {"id":"solve:two","kind":"solve","label":"two","attributes":{
                "thread_id":"T-two","definition_digest":"digest-two","game":"game-two"
            },"provenance":{"source_ref":"service:ui/ryeos-ui/field/runs","source_revision":"revision:records","evidence":[]}},
            {"id":"solve:three","kind":"solve","label":"same thread, different definition","attributes":{
                "thread_id":"T-two","definition_digest":"digest-three","game":"game-two"
            },"provenance":{"source_ref":"service:ui/ryeos-ui/field/runs","source_revision":"revision:records","evidence":[]}}
        ]);
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: records.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(data),
                error: None,
            },
        });
        let list_instance = core
            .active_view_set()
            .unwrap()
            .tiles
            .values()
            .find(|tile| tile.view.view_ref == "view:test/list")
            .unwrap()
            .instance_key
            .clone();
        let solve_instance = core
            .active_view_set()
            .unwrap()
            .tiles
            .values()
            .find(|tile| tile.view.view_ref == "view:test/solve")
            .unwrap()
            .instance_key
            .clone();
        let solve_key = RyeOsSourceInstanceKey::named(solve_instance.clone(), "solve").encode();
        let mut previous_subject = None;
        for (entity, thread, digest, game) in [
            ("solve:one", "T-one", "digest-one", "game-one"),
            ("solve:two", "T-two", "digest-two", "game-two"),
            ("solve:three", "T-two", "digest-three", "game-two"),
        ] {
            let effects = core.dispatch(RyeOsEvent::Ui {
                event: RyeOsUiEvent::SetFieldSelection {
                    instance_key: list_instance.clone(),
                    entity_id: Some(entity.into()),
                },
            });
            assert_eq!(
                active_selection(&core),
                serde_json::json!({
                    "thread_id": thread, "definition_digest": digest,
                    "game": game, "entity_id": entity,
                })
            );
            assert!(
                effects
                    .iter()
                    .any(|effect| source_request(effect).is_some_and(
                        |(_, view, channel, params)| view == "view:test/solve"
                            && channel == "solve"
                            && params["thread_id"] == thread
                            && params["max_depth"] == 32
                            && params["max_nodes"] == 1000
                            && params.get("definition_digest").is_none()
                            && params.get("project_path").is_none()
                            && params["cursor"]["mode"] == "live"
                    ))
            );
            assert!(!effects.iter().any(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "records")
            }));
            if entity != "solve:one" {
                assert!(
                    !core.data.field_sources.contains_key(&solve_key),
                    "the previously installed solve must be evicted before the replacement settles"
                );
                assert_eq!(
                    core.field_local_mut(&solve_instance).unwrap().cursor,
                    FieldCursorState::Live
                );
                assert_eq!(
                    core.field_cursor_scopes.values().next().unwrap().cursor,
                    FieldCursorState::Live
                );
                // The replay scope includes the definition digest; the source
                // request intentionally does not. Source fingerprints alone
                // therefore cannot distinguish these same-thread selections.
                let subject = core
                    .field_cursor_scopes
                    .values()
                    .next()
                    .unwrap()
                    .subject_fingerprint
                    .clone();
                assert!(!subject.is_empty());
                assert_ne!(
                    Some(subject),
                    previous_subject,
                    "same-thread new-definition selection must not retain the previous fingerprint"
                );
            }
            // Install T-one, then T-two/digest-two, so the final same-thread
            // digest change tests a real cached result and non-live cursor.
            if entity != "solve:three" {
                let solve_fetch = effects
                    .iter()
                    .find(|effect| {
                        source_request(effect).is_some_and(|(_, view, channel, _)| {
                            view == "view:test/solve" && channel == "solve"
                        })
                    })
                    .unwrap();
                let mut solve_data = facts("solve");
                solve_data["subject"] = serde_json::json!({"kind": "thread", "id": thread});
                core.dispatch(RyeOsEvent::EffectResult {
                    result: RyeOsEffectResult {
                        id: solve_fetch.id,
                        ok: true,
                        kind: RyeOsEffectResultKind::SourceData,
                        data: Some(solve_data),
                        error: None,
                    },
                });
                assert!(core.data.field_sources.contains_key(&solve_key));
                previous_subject = Some(
                    core.field_cursor_scopes
                        .values()
                        .next()
                        .unwrap()
                        .subject_fingerprint
                        .clone(),
                );
                assert!(previous_subject.is_some());
                let cut = FieldCursorState::BraidCut {
                    anchor: FieldEventRefState {
                        chain_root_id: thread.into(),
                        chain_seq: if entity == "solve:one" { 7 } else { 8 },
                        event_hash: if entity == "solve:one" { "7" } else { "8" }.repeat(64),
                    },
                };
                core.set_field_cursor(solve_instance.clone(), cut.clone(), false);
                assert_eq!(core.field_local_mut(&solve_instance).unwrap().cursor, cut);
                assert_eq!(
                    core.field_cursor_scopes.values().next().unwrap().cursor,
                    cut
                );
            }
        }
        assert_eq!(
            core.field_local_mut(&solve_instance).unwrap().cursor,
            FieldCursorState::Live
        );
        assert_eq!(
            core.field_cursor_scopes.values().next().unwrap().cursor,
            FieldCursorState::Live
        );
    }

    #[test]
    fn accepted_refresh_records_projected_changes_without_exiting_other_sources() {
        let mut core = core();
        let initial = core.initial_effects();
        let project = initial
            .into_iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "project")
            })
            .unwrap();
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: project.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(facts("project")),
                error: None,
            },
        });
        let instance_key = core
            .active_view_set()
            .unwrap()
            .tiles
            .values()
            .next()
            .unwrap()
            .instance_key
            .clone();

        let execution_effects = core.dispatch(RyeOsEvent::Ui {
            event: RyeOsUiEvent::SetFieldSelection {
                instance_key: instance_key.clone(),
                entity_id: Some("run:one".to_string()),
            },
        });
        let execution = execution_effects
            .into_iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "execution")
            })
            .unwrap();
        let mut execution_facts = facts("execution");
        execution_facts["entities"] = serde_json::json!([{
            "id": "occurrence:kept", "kind": "occurrence", "label": "kept",
            "attributes": {},
            "provenance": { "source_ref": "service:execution", "source_revision": "revision:execution", "evidence": [] }
        }]);
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: execution.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(execution_facts),
                error: None,
            },
        });
        core.dispatch(RyeOsEvent::Tick { now_ms: 3_001 });

        let project_refresh = core
            .refresh_source_channel(instance_key.clone(), "view:test/field", "project")
            .pop()
            .unwrap();
        let mut updated = facts("project");
        updated["revision"] = serde_json::json!("revision:project:2");
        updated["entities"] = serde_json::json!([
            {
                "id": "run:one", "kind": "run", "label": "one", "status": "completed",
                "attributes": { "thread": { "id": "T-one", "facets": {} } },
                "provenance": { "source_ref": "service:project", "source_revision": "revision:project:2", "evidence": [] }
            },
            {
                "id": "run:three", "kind": "run", "label": "three", "status": "running",
                "attributes": { "thread": { "id": "T-three", "facets": {} } },
                "provenance": { "source_ref": "service:project", "source_revision": "revision:project:2", "evidence": [] }
            }
        ]);
        updated["relations"] = serde_json::json!([{
            "id": "relation:one-three", "kind": "precedes",
            "source_id": "run:one", "target_id": "run:three", "directed": true,
            "attributes": {},
            "provenance": { "source_ref": "service:project", "source_revision": "revision:project:2", "evidence": [] }
        }]);
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: project_refresh.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(updated),
                error: None,
            },
        });

        let (_, vm) =
            super::super::view_model::field_vm_for_instance(&core, &instance_key).unwrap();
        let changes = vm
            .changes
            .iter()
            .map(|change| (change.id.as_str(), change.kind))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(
            changes["run:one"],
            field::RyeOsFieldChangeKind::StatusChanged
        );
        assert_eq!(changes["run:two"], field::RyeOsFieldChangeKind::Exited);
        assert_eq!(changes["run:three"], field::RyeOsFieldChangeKind::Entered);
        assert_eq!(
            changes["relation:one-three"],
            field::RyeOsFieldChangeKind::RelationAdded
        );
        assert!(!changes.contains_key("occurrence:kept"));
        assert_eq!(
            vm.changes
                .iter()
                .find(|change| change.id == "run:two")
                .and_then(|change| change.tombstone.as_ref())
                .map(|tombstone| tombstone.label.as_str()),
            Some("two")
        );

        // A change still showing keeps the ticks rebuilding the view; the
        // tick that carries it out of its window does too, and the next one
        // finds nothing left to move.
        let before = core.generation;
        core.dispatch(RyeOsEvent::Tick { now_ms: 4_000 });
        assert_ne!(core.generation, before, "a showing change");
        core.dispatch(RyeOsEvent::Tick { now_ms: 6_002 });
        let (_, vm) =
            super::super::view_model::field_vm_for_instance(&core, &instance_key).unwrap();
        assert!(vm.changes.is_empty());
        core.runtime.activity_pulse = 0.0;
        core.runtime.attention_until_ms = 0;
        let settled = core.generation;
        core.dispatch(RyeOsEvent::Tick { now_ms: 6_252 });
        assert_eq!(core.generation, settled, "an expired change moves nothing");
    }

    #[test]
    fn shared_arrow_and_enter_commands_navigate_and_activate_field_entities() {
        use crate::ui::keymap::{RyeOsKey, RyeOsKeyEvent, RyeOsKeyModifiers, ryeos_key_command};
        use crate::ui::model::RyeOsFocusTarget;

        let mut core = core();
        let project = core
            .initial_effects()
            .into_iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "project")
            })
            .unwrap();
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: project.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(facts("project")),
                error: None,
            },
        });
        let tile_id = core
            .active_view_set()
            .unwrap()
            .tiles
            .keys()
            .next()
            .copied()
            .unwrap();
        core.active_view_set_mut().unwrap().focused_tile = tile_id;
        core.active_view_set_mut().unwrap().focus_target = Some(RyeOsFocusTarget::ViewSetTile {
            tile_id: tile_id.0.to_string(),
        });

        let down = ryeos_key_command(
            RyeOsKeyEvent {
                key: RyeOsKey::ArrowDown,
                modifiers: RyeOsKeyModifiers::default(),
            },
            core.key_context(),
        );
        core.apply_key_command(down);
        assert_eq!(active_selection(&core)["entity_id"], "run:two");

        let enter = ryeos_key_command(
            RyeOsKeyEvent {
                key: RyeOsKey::Enter,
                modifiers: RyeOsKeyModifiers::default(),
            },
            core.key_context(),
        );
        core.apply_key_command(enter);
        assert_eq!(active_selection(&core)["thread_id"], "T-two");
    }

    #[test]
    fn search_navigation_reveals_the_matched_group_and_layer() {
        let mut core = core();
        let project = core
            .initial_effects()
            .into_iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "project")
            })
            .unwrap();
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: project.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(facts("project")),
                error: None,
            },
        });
        let instance_key = core
            .active_view_set()
            .unwrap()
            .tiles
            .values()
            .next()
            .unwrap()
            .instance_key
            .clone();
        let local = core.field_local_mut(&instance_key).unwrap();
        local.collapsed_groups.insert("runs".to_string());
        local.hidden_layers.insert("live".to_string());

        core.dispatch(RyeOsEvent::Ui {
            event: RyeOsUiEvent::SetFieldQuery {
                instance_key: instance_key.clone(),
                query: "two".to_string(),
            },
        });
        let local = core.field_local_mut(&instance_key).unwrap();
        assert_eq!(local.selected.as_deref(), Some("run:two"));
        assert!(!local.collapsed_groups.contains("runs"));
        assert!(!local.hidden_layers.contains("live"));

        let local = core.field_local_mut(&instance_key).unwrap();
        local.collapsed_groups.insert("runs".to_string());
        local.hidden_layers.insert("live".to_string());
        core.dispatch(RyeOsEvent::Ui {
            event: RyeOsUiEvent::SetFieldSelection {
                instance_key: instance_key.clone(),
                entity_id: Some("run:one".to_string()),
            },
        });
        let local = core.field_local_mut(&instance_key).unwrap();
        assert!(local.collapsed_groups.contains("runs"));
        assert!(local.hidden_layers.contains("live"));
    }

    #[test]
    fn playback_stops_and_clears_awaiting_when_the_next_fetch_fails() {
        let mut core = core();
        let project = core
            .initial_effects()
            .into_iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "project")
            })
            .unwrap();
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: project.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(facts("project")),
                error: None,
            },
        });
        let instance_key = core
            .active_view_set()
            .unwrap()
            .tiles
            .values()
            .next()
            .unwrap()
            .instance_key
            .clone();
        let execution = core
            .dispatch(RyeOsEvent::Ui {
                event: RyeOsUiEvent::SetFieldSelection {
                    instance_key: instance_key.clone(),
                    entity_id: Some("run:one".to_string()),
                },
            })
            .into_iter()
            .find(|effect| {
                source_request(effect).is_some_and(|(_, _, channel, _)| channel == "execution")
            })
            .unwrap();
        let mut replay = facts("execution");
        replay["subject"] = serde_json::json!({"kind": "thread", "id": "T-one"});
        replay["replay"] = serde_json::json!({
            "capability": "adjacent_event_refs",
            "previous": null,
            "next": {"chain_root_id": "T-one", "chain_seq": 2, "event_hash": "hash-2"},
            "live_head": {"chain_root_id": "T-one", "chain_seq": 3, "event_hash": "hash-3"}
        });
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: execution.id,
                ok: true,
                kind: RyeOsEffectResultKind::SourceData,
                data: Some(replay),
                error: None,
            },
        });
        core.dispatch(RyeOsEvent::Ui {
            event: RyeOsUiEvent::SetFieldPlayback {
                instance_key: instance_key.clone(),
                playing: true,
            },
        });
        let unrelated =
            core.refresh_source_channel(instance_key.clone(), "view:test/field", "project");
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: unrelated[0].id,
                ok: false,
                kind: RyeOsEffectResultKind::SourceData,
                data: None,
                error: Some("unrelated fixture failure".into()),
            },
        });
        assert!(
            core.field_local_mut(&instance_key)
                .unwrap()
                .playback
                .playing
        );

        let (stepped_effects, stepped) = core.step_field_playback();
        assert!(stepped, "a playing field is stepped by the tick");
        let next = stepped_effects.into_iter().next().unwrap();
        assert!(
            core.field_local_mut(&instance_key)
                .unwrap()
                .playback
                .awaiting
                .is_some()
        );
        core.dispatch(RyeOsEvent::EffectResult {
            result: RyeOsEffectResult {
                id: next.id,
                ok: false,
                kind: RyeOsEffectResultKind::SourceData,
                data: None,
                error: Some("fixture failure".into()),
            },
        });
        let playback = &core.field_local_mut(&instance_key).unwrap().playback;
        assert!(!playback.playing);
        assert!(playback.awaiting.is_none());
    }
}
