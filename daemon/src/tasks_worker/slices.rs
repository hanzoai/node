//! Optional idle-only P4 windows on a dedicated research queue worker.
//! One three-minute UTC window per hour across the entire roster. No banking.
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

const HOUR: u64 = 3600;
const WINDOW: u64 = HOUR / 20;
// Leave time for cancellation and worker cleanup.
const DRAIN: u64 = 25;

pub(super) fn admit(input: &Value, roster: &str) -> Result<u64, (&'static str, u64)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ("research_clock", 60))?
        .as_secs();
    slot(input, roster, now)
}

fn slot(input: &Value, roster: &str, now: u64) -> Result<u64, (&'static str, u64)> {
    let agents: Vec<_> = roster.split(',').map(str::trim).collect();
    if agents.len() > 32
        || agents
            .iter()
            .enumerate()
            .any(|(i, a)| a.is_empty() || *a == "unknown" || agents[..i].contains(a))
    {
        return Err(("research_roster", 300));
    }
    let agent = input["scientist"]["agent_id"].as_str().unwrap_or("");
    let index = agents
        .iter()
        .position(|a| *a == agent)
        .ok_or(("research_unassigned", 300))? as u64;
    let seconds = input["max_compute_seconds"]
        .as_u64()
        .filter(|n| (1..=WINDOW - DRAIN).contains(n))
        .ok_or(("research_budget", 300))?;
    let cycle = HOUR * agents.len() as u64;
    let phase = (now % cycle + cycle - index * HOUR) % cycle;
    if phase > WINDOW - DRAIN - seconds {
        return Err(("research_wait_turn", cycle - phase));
    }
    Ok(WINDOW - DRAIN - phase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn one_shared_five_percent_ceiling_and_equal_turns() {
        let roster = "a,b,c,d";
        let mut ticks = [0; 4];
        for time in 0..4 * HOUR {
            let mut running = 0;
            for (i, a) in roster.split(',').enumerate() {
                if slot(
                    &json!({"scientist":{"agent_id":a},"max_compute_seconds":1}),
                    roster,
                    time,
                )
                .is_ok()
                {
                    ticks[i] += 1;
                    running += 1;
                }
            }
            assert!(running <= 1);
        }
        assert_eq!(ticks, [WINDOW - DRAIN; 4]);
        assert!(ticks.iter().sum::<u64>() <= 4 * HOUR / 20);
    }
    #[test]
    fn refuse_unknowns_overrun_and_wrong_turn() {
        let mut job = json!({"scientist":{"agent_id":"a"},"max_compute_seconds":120});
        assert_eq!(slot(&job, "a,b", 35), Ok(120));
        assert_eq!(slot(&job, "a,b", 36), Err(("research_wait_turn", 7164)));
        assert!(slot(&job, "a,b", HOUR).is_err());
        assert!(slot(&job, "a,a", 0).is_err());
        assert!(slot(&job, "b,c", 0).is_err());
        job["max_compute_seconds"] = json!(156);
        assert!(slot(&job, "a,b", 0).is_err());
        assert!(slot(&Value::Null, "a,b", 0).is_err());
    }
}
