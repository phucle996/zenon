use zenon_core::{Result, ZenonError};

use crate::schema::{BoxRuleAction, BoxRuleDef, BoxRuleTrigger};

#[inline(always)]
fn encode_trigger_node(trigger: &BoxRuleTrigger) -> u64 {
    match *trigger {
        BoxRuleTrigger::TableWrite { table_id, .. } => u64::from(table_id.0),
        BoxRuleTrigger::BoxPush { box_id } => (1u64 << 32) | u64::from(box_id.0),
    }
}

#[inline(always)]
fn encode_action_node(action: &BoxRuleAction) -> u64 {
    match *action {
        BoxRuleAction::ApplyIntoTable { table_id, .. } => u64::from(table_id.0),
        BoxRuleAction::PushIntoBox { box_id, .. } => (1u64 << 32) | u64::from(box_id.0),
    }
}

pub fn validate_rule_no_cycle(existing: &[BoxRuleDef], candidate: &BoxRuleDef) -> Result<()> {
    let start = encode_trigger_node(&candidate.trigger);
    let target = encode_action_node(&candidate.action);
    if start == target {
        return Err(ZenonError::InvalidArg(
            "box rule cycle detected: self-loop".into(),
        ));
    }

    let mut edges: Vec<(u64, u64)> = Vec::with_capacity(existing.len() + 1);
    for rule in existing.iter().chain(std::iter::once(candidate)) {
        if rule.ns_id != candidate.ns_id {
            continue;
        }
        edges.push((
            encode_trigger_node(&rule.trigger),
            encode_action_node(&rule.action),
        ));
    }
    edges.sort_unstable_by_key(|&(src, _)| src);

    let cap = edges.len().clamp(4, 32);
    let mut stack = Vec::with_capacity(cap);
    let mut visited = Vec::with_capacity(cap);
    stack.push(target);

    while let Some(cur) = stack.pop() {
        if cur == start {
            return Err(ZenonError::InvalidArg(
                "box rule cycle detected across table/box graph".into(),
            ));
        }
        match visited.binary_search(&cur) {
            Ok(_) => continue,
            Err(ins) => visited.insert(ins, cur),
        }
        let pos = edges.partition_point(|&(src, _)| src < cur);
        for &(src, dst) in &edges[pos..] {
            if src != cur {
                break;
            }
            stack.push(dst);
        }
    }
    Ok(())
}
