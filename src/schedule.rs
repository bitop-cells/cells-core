//! Wire objects for a bounded schedule within a cell's lease.

use crate::compute;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn key(value: &str) -> bool {
    lowercase_hex(value, 32)
}

pub fn command(value: &str) -> bool {
    value.len() <= 1024 && !value.trim().is_empty() && !value.contains('\0')
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schedule_id: String,
    pub cell_id: String,
    pub generation: u64,
    pub expires_at: u64,
    pub workload: String,
    pub command_sha256: String,
    pub interval_seconds: u64,
    pub count: u64,
}

impl Plan {
    pub fn valid(&self) -> bool {
        key(&self.schedule_id)
            && self.cell_id.strip_prefix("c-").is_some_and(key)
            && (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && (1..=MAX_SAFE_INTEGER).contains(&self.expires_at)
            && compute::label(&self.workload)
            && lowercase_hex(&self.command_sha256, 64)
            && (10..=3600).contains(&self.interval_seconds)
            && (2..=8).contains(&self.count)
    }

    fn due_at(&self, start: u64, number: u64) -> Option<u64> {
        start.checked_add(number.checked_mul(self.interval_seconds)?)
    }

    fn fits(&self, start: u64) -> bool {
        start > 0
            && self
                .due_at(start, self.count)
                .and_then(|last| last.checked_add(10))
                .is_some_and(|end| end <= self.expires_at)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum State {
    Approved,
    Active,
    Completed,
    Cancelled,
    Blocked,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RunState {
    Pending,
    Running,
    Passed,
    Failed,
    Missed,
    Cancelled,
    Blocked,
    Unconfirmed,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub number: u64,
    pub due_at: u64,
    pub state: RunState,
    pub operation_id: Option<String>,
    pub admitted_at: Option<u64>,
    pub exit_code: Option<u8>,
}

impl Run {
    fn valid_result(&self, interval: u64) -> bool {
        use RunState::*;

        match (self.state, self.exit_code) {
            (Pending | Missed | Cancelled | Blocked, None) => {
                return self.operation_id.is_none() && self.admitted_at.is_none();
            }
            (Running | Unconfirmed, None) | (Passed, Some(0)) | (Failed, Some(1..=255)) => {}
            _ => return false,
        }
        let Some(at) = self.admitted_at else {
            return false;
        };
        self.operation_id.is_some()
            && at <= MAX_SAFE_INTEGER
            && at
                .checked_sub(self.due_at)
                .is_some_and(|delay| delay < interval.min(15))
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub plan: Plan,
    pub state: State,
    pub start_request_id: Option<String>,
    pub cancel_request_id: Option<String>,
    pub started_at: Option<u64>,
    pub runs: Vec<Run>,
}

impl Status {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() > 8192 {
            return None;
        }
        // Decode the original bytes before a JSON map can collapse duplicate fields.
        let status: Self = serde_json::from_slice(raw).ok()?;
        if !status.valid() {
            return None;
        }
        // Require named objects, explicit nulls and string enums at every level.
        let wire: serde_json::Value = serde_json::from_slice(raw).ok()?;
        (wire == serde_json::to_value(&status).ok()?).then_some(status)
    }

    pub fn same_plan(&self, other: &Self) -> bool {
        self.plan == other.plan
    }

    pub fn can_start(&self, now: u64) -> bool {
        self.state == State::Approved && self.valid() && self.plan.fits(now)
    }

    pub fn valid(&self) -> bool {
        if !self.plan.valid() {
            return false;
        }
        if self.state == State::Approved {
            return self.start_request_id.is_none()
                && self.cancel_request_id.is_none()
                && self.started_at.is_none()
                && self.runs.is_empty();
        }
        let (Some(start_id), Some(start)) = (self.start_request_id.as_deref(), self.started_at)
        else {
            return false;
        };
        if !self.plan.fits(start)
            || self.runs.len() != self.plan.count as usize
            || (self.state == State::Cancelled) != self.cancel_request_id.is_some()
        {
            return false;
        }

        // Schedule, start, cancel and operation keys share one namespace.
        let mut seen = HashSet::from([self.plan.schedule_id.as_str()]);
        let ids = std::iter::once(start_id)
            .chain(self.cancel_request_id.as_deref())
            .chain(
                self.runs
                    .iter()
                    .filter_map(|run| run.operation_id.as_deref()),
            );
        for id in ids {
            if !key(id) || !seen.insert(id) {
                return false;
            }
        }
        for (number, run) in (1..=self.plan.count).zip(&self.runs) {
            if run.number != number
                || self.plan.due_at(start, number) != Some(run.due_at)
                || run.admitted_at.is_some_and(|at| at >= self.plan.expires_at)
                || !run.valid_result(self.plan.interval_seconds)
            {
                return false;
            }
        }
        self.valid_sequence()
    }

    fn valid_sequence(&self) -> bool {
        use RunState::*;

        let mut rest = self
            .runs
            .iter()
            .map(|run| run.state)
            .skip_while(|&state| matches!(state, Passed | Failed | Missed));
        match (self.state, rest.next()) {
            (State::Completed, None) => true,
            (State::Active, Some(Running | Pending)) => rest.all(|state| state == Pending),
            (State::Blocked, Some(Blocked | Unconfirmed))
            | (State::Cancelled, Some(Running | Unconfirmed | Cancelled)) => {
                rest.all(|state| state == Cancelled)
            }
            // A cancellation can race with the final running check's result.
            (State::Cancelled, None) => self
                .runs
                .last()
                .is_some_and(|run| matches!(run.state, Passed | Failed)),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const SCHEDULE: &str = "0123456789abcdef0123456789abcdef";
    const CELL: &str = "c-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const START: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const CANCEL: &str = "cccccccccccccccccccccccccccccccc";

    fn approved() -> Status {
        Status {
            plan: Plan {
                schedule_id: SCHEDULE.into(),
                cell_id: CELL.into(),
                generation: 2,
                expires_at: 1000,
                workload: "probe".into(),
                command_sha256: SCHEDULE.repeat(2),
                interval_seconds: 20,
                count: 2,
            },
            state: State::Approved,
            start_request_id: None,
            cancel_request_id: None,
            started_at: None,
            runs: vec![],
        }
    }

    fn started(state: State, states: &[RunState]) -> Status {
        use RunState::*;

        let mut s = approved();
        s.plan.count = states.len() as u64;
        s.state = state;
        s.start_request_id = Some(START.into());
        s.cancel_request_id = (state == State::Cancelled).then(|| CANCEL.into());
        s.started_at = Some(100);
        for (number, &state) in (1u64..).zip(states) {
            let due_at = 100 + number * 20;
            let admitted = matches!(state, Running | Passed | Failed | Unconfirmed);
            s.runs.push(Run {
                number,
                due_at,
                state,
                operation_id: admitted.then(|| format!("{number:032x}")),
                admitted_at: admitted.then_some(due_at),
                exit_code: match state {
                    Passed => Some(0),
                    Failed => Some(1),
                    _ => None,
                },
            });
        }
        s
    }

    fn check(s: &Status, valid: bool) {
        assert_eq!(s.valid(), valid, "{s:?}");
        let parsed = Status::parse(&serde_json::to_vec(s).unwrap());
        assert_eq!(parsed.as_ref(), valid.then_some(s), "{s:?}");
    }

    fn reject(value: &Value) {
        assert!(
            Status::parse(value.to_string().as_bytes()).is_none(),
            "{value}"
        );
    }

    #[test]
    fn keys_commands_and_plan_bounds() {
        assert!(key(SCHEDULE));
        for bad in [
            SCHEDULE[1..].to_owned(),
            format!("{SCHEDULE}0"),
            SCHEDULE.to_uppercase(),
            SCHEDULE.replace("ab", "é"),
            SCHEDULE.replace('f', "g"),
        ] {
            assert!(!key(&bad));
        }
        assert!(command("  check\n"));
        assert!(command(&"é".repeat(512)));
        assert!(!command(&format!("{}x", "é".repeat(512))));
        for bad in ["", " \t\n\u{2003}", "check\0now"] {
            assert!(!command(bad));
        }

        let mut s = approved();
        s.plan.generation = MAX_SAFE_INTEGER;
        s.plan.expires_at = MAX_SAFE_INTEGER;
        s.plan.interval_seconds = 3600;
        s.plan.count = 8;
        check(&s, true);
        for (field, bad) in [
            ("schedule_id", json!("")),
            ("schedule_id", json!(SCHEDULE.to_uppercase())),
            ("cell_id", json!(SCHEDULE)),
            ("cell_id", json!(format!("c-{}", SCHEDULE.to_uppercase()))),
            ("generation", json!(0)),
            ("generation", json!(MAX_SAFE_INTEGER + 1)),
            ("expires_at", json!(0)),
            ("expires_at", json!(MAX_SAFE_INTEGER + 1)),
            ("workload", json!("Invalid")),
            ("workload", json!("a".repeat(33))),
            ("command_sha256", json!("A".repeat(64))),
            ("command_sha256", json!("0".repeat(63))),
            ("command_sha256", json!("0".repeat(65))),
            ("interval_seconds", json!(9)),
            ("interval_seconds", json!(3601)),
            ("count", json!(1)),
            ("count", json!(9)),
        ] {
            let mut wire = json!(s);
            wire["plan"][field] = bad;
            reject(&wire);
        }
    }

    #[test]
    fn same_plan_compares_every_plan_field_across_states() {
        let s = approved();
        assert!(s.same_plan(&started(State::Active, &[RunState::Pending; 2])));
        for (field, changed) in [
            ("schedule_id", json!(START)),
            ("cell_id", json!(format!("c-{START}"))),
            ("generation", json!(3)),
            ("expires_at", json!(1001)),
            ("workload", json!("audit")),
            ("command_sha256", json!(START.repeat(2))),
            ("interval_seconds", json!(21)),
            ("count", json!(3)),
        ] {
            let mut wire = json!(s);
            wire["plan"][field] = changed;
            let other = Status::parse(wire.to_string().as_bytes()).unwrap();
            assert!(!s.same_plan(&other), "{field}");
        }
    }

    #[test]
    fn only_a_clean_approval_can_start_and_the_last_due_time_needs_ten_seconds() {
        let s = approved();
        check(&s, true);
        assert!(s.can_start(1));
        assert!(s.can_start(950));
        for now in [0, 951, 1000, u64::MAX - 40, u64::MAX] {
            assert!(!s.can_start(now));
        }
        let mut active = started(State::Active, &[RunState::Pending; 2]);
        assert!(!active.can_start(100));
        active.plan.expires_at = 150;
        check(&active, true);
        active.plan.expires_at = 149;
        check(&active, false);
        for invalid in [
            Status {
                start_request_id: Some(START.into()),
                ..s.clone()
            },
            Status {
                cancel_request_id: Some(CANCEL.into()),
                ..s.clone()
            },
            Status {
                started_at: Some(100),
                ..s.clone()
            },
            Status {
                runs: active.runs,
                ..s.clone()
            },
        ] {
            check(&invalid, false);
            assert!(!invalid.can_start(100));
        }
        let mut invalid = s;
        invalid.plan.count = u64::MAX;
        assert!(!invalid.can_start(100));
    }

    #[test]
    fn wire_is_bounded_and_requires_named_objects_and_explicit_nulls() {
        use RunState::*;

        let s = started(State::Active, &[Running, Pending]);
        let mut raw = serde_json::to_vec(&s).unwrap();
        raw.resize(8192, b' ');
        assert_eq!(Status::parse(&raw), Some(s.clone()));
        raw.push(b' ');
        assert!(Status::parse(&raw).is_none());
        assert!(Status::parse(b"").is_none());
        let wire = json!(s);
        assert_eq!(wire["state"], "active");
        assert_eq!(wire["runs"][0]["state"], "running");
        assert_eq!(wire["runs"][1]["state"], "pending");
        assert!(Status::parse(format!("{wire}{{}}").as_bytes()).is_none());
        for path in ["", "/plan", "/runs/1"] {
            let object = wire.pointer(path).unwrap();
            let original = object.to_string();
            let mut extra = wire.clone();
            extra.pointer_mut(path).unwrap()["command"] = json!("check");
            reject(&extra);
            for (field, value) in object.as_object().unwrap() {
                let mut missing = wire.clone();
                missing
                    .pointer_mut(path)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
                reject(&missing);
                let duplicate = format!(r#"{{"{field}":{value},{}"#, &original[1..]);
                let bad = wire.to_string().replacen(&original, &duplicate, 1);
                assert!(Status::parse(bad.as_bytes()).is_none(), "{bad}");
            }
        }
        let duplicate = wire.to_string().replace(
            r#""exit_code":null"#,
            r#""exit_code":null,"exit_cod\u0065":null"#,
        );
        assert!(Status::parse(duplicate.as_bytes()).is_none());
        let positional = json!([SCHEDULE, CELL, 2, 1000, "probe", SCHEDULE.repeat(2), 20, 2]);
        for (path, bad) in [
            ("", json!([s.plan, "active", START, null, 100, s.runs])),
            ("/plan", positional),
            ("/runs/1", json!([2, 140, "pending", null, null, null])),
            ("/state", json!({"active": null})),
            ("/runs/1/state", json!({"pending": null})),
            ("/plan/count", json!(2.0)),
            ("/started_at", json!("100")),
        ] {
            let mut changed = wire.clone();
            *changed.pointer_mut(path).unwrap() = bad;
            reject(&changed);
        }
    }

    #[test]
    fn keys_are_distinct_across_the_whole_schedule() {
        use RunState::*;

        let s = started(State::Cancelled, &[Passed, Running, Cancelled]);
        check(&s, true);
        let wire = json!(s);
        let paths = [
            "/plan/schedule_id",
            "/start_request_id",
            "/cancel_request_id",
            "/runs/0/operation_id",
            "/runs/1/operation_id",
        ];
        for (i, &path) in paths.iter().enumerate() {
            for value in [Value::Null, json!("bad"), json!(START.to_uppercase())] {
                let mut bad = wire.clone();
                *bad.pointer_mut(path).unwrap() = value;
                reject(&bad);
            }
            for &earlier in &paths[..i] {
                let mut bad = wire.clone();
                *bad.pointer_mut(path).unwrap() = wire.pointer(earlier).unwrap().clone();
                reject(&bad);
            }
        }
        for mut other in [
            started(State::Active, &[Pending, Pending]),
            started(State::Completed, &[Passed, Missed]),
            started(State::Blocked, &[Blocked, Cancelled]),
        ] {
            other.cancel_request_id = Some(CANCEL.into());
            check(&other, false);
        }
    }

    #[test]
    fn run_count_number_due_time_and_admission_window_must_agree() {
        use RunState::*;

        let s = started(State::Active, &[Running, Pending]);
        for (path, bad) in [
            ("/started_at", Value::Null),
            ("/started_at", json!(0)),
            ("/started_at", json!(u64::MAX)),
            ("/plan/count", json!(3)),
            ("/runs/0/number", json!(0)),
            ("/runs/1/number", json!(1)),
            ("/runs/1/due_at", json!(139)),
            ("/runs/1/due_at", json!(u64::MAX)),
        ] {
            let mut wire = json!(s);
            *wire.pointer_mut(path).unwrap() = bad;
            reject(&wire);
        }
        for interval in [10u64, 15, 20] {
            let mut active = s.clone();
            active.plan.interval_seconds = interval;
            let due = 100 + interval;
            active.runs[0].due_at = due;
            active.runs[1].due_at = due + interval;
            let end = due + interval.min(15);
            for (at, valid) in [(due - 1, false), (due, true), (end - 1, true), (end, false)] {
                active.runs[0].admitted_at = Some(at);
                check(&active, valid);
            }
        }
        let mut last = started(State::Completed, &[Missed, Passed]);
        last.plan.expires_at = 150;
        for (at, valid) in [(149, true), (150, false), (154, false)] {
            last.runs[1].admitted_at = Some(at);
            check(&last, valid);
        }
        last.plan.expires_at = MAX_SAFE_INTEGER;
        last.started_at = Some(MAX_SAFE_INTEGER - 50);
        last.runs[0].due_at = MAX_SAFE_INTEGER - 30;
        last.runs[1].due_at = MAX_SAFE_INTEGER - 10;
        last.runs[1].admitted_at = Some(MAX_SAFE_INTEGER - 1);
        check(&last, true);
        last.runs[1].admitted_at = Some(MAX_SAFE_INTEGER + 1);
        check(&last, false);
    }

    #[test]
    fn only_admitted_runs_have_an_operation_and_only_results_have_exit_codes() {
        use RunState::*;

        for (state, first, next) in [
            (State::Active, Pending, Pending),
            (State::Active, Running, Pending),
            (State::Completed, Passed, Passed),
            (State::Completed, Failed, Passed),
            (State::Completed, Missed, Passed),
            (State::Cancelled, Cancelled, Cancelled),
            (State::Blocked, Blocked, Cancelled),
            (State::Blocked, Unconfirmed, Cancelled),
        ] {
            let s = started(state, &[first, next]);
            check(&s, true);
            let mut wrong = s.clone();
            wrong.runs[0].operation_id = s.runs[0].operation_id.is_none().then(|| "d".repeat(32));
            check(&wrong, false);
            let mut wrong = s.clone();
            wrong.runs[0].admitted_at = s.runs[0].admitted_at.is_none().then_some(120);
            check(&wrong, false);
            for code in [None, Some(0), Some(1), Some(255)] {
                let mut changed = s.clone();
                changed.runs[0].exit_code = code;
                let valid = match first {
                    Passed => code == Some(0),
                    Failed => matches!(code, Some(1 | 255)),
                    _ => code.is_none(),
                };
                check(&changed, valid);
            }
        }
        let mut wire = json!(started(State::Completed, &[Failed, Passed]));
        for bad in [json!(-1), json!(256), json!(1.0)] {
            wire["runs"][0]["exit_code"] = bad;
            reject(&wire);
        }
    }

    #[test]
    fn schedule_state_constrains_the_entire_run_sequence() {
        use RunState::*;

        let cases: &[(State, &[RunState], bool)] = &[
            (State::Active, &[Pending, Pending], true),
            (
                State::Active,
                &[Passed, Failed, Missed, Running, Pending],
                true,
            ),
            (State::Active, &[Missed, Running], true),
            (State::Active, &[Passed, Failed], false),
            (State::Active, &[Running, Running], false),
            (State::Active, &[Pending, Running], false),
            (State::Active, &[Running, Missed], false),
            (State::Active, &[Blocked, Pending], false),
            (State::Active, &[Unconfirmed, Pending], false),
            (State::Active, &[Running, Cancelled], false),
            (State::Completed, &[Passed; 8], true),
            (State::Completed, &[Passed, Failed, Missed], true),
            (State::Completed, &[Passed, Pending], false),
            (State::Completed, &[Failed, Running], false),
            (State::Completed, &[Cancelled, Cancelled], false),
            (State::Blocked, &[Missed, Blocked, Cancelled], true),
            (State::Blocked, &[Failed, Unconfirmed], true),
            (State::Blocked, &[Passed, Cancelled], false),
            (State::Blocked, &[Running, Cancelled], false),
            (State::Blocked, &[Blocked, Unconfirmed], false),
            (State::Blocked, &[Unconfirmed, Pending], false),
            (State::Cancelled, &[Passed, Cancelled], true),
            (State::Cancelled, &[Running, Cancelled], true),
            (State::Cancelled, &[Unconfirmed, Cancelled], true),
            (State::Cancelled, &[Missed, Running], true),
            (State::Cancelled, &[Missed, Unconfirmed], true),
            (State::Cancelled, &[Missed, Passed], true),
            (State::Cancelled, &[Passed, Failed], true),
            (State::Cancelled, &[Passed, Missed], false),
            (State::Cancelled, &[Blocked, Cancelled], false),
            (State::Cancelled, &[Cancelled, Running], false),
            (State::Cancelled, &[Running, Unconfirmed], false),
            (State::Cancelled, &[Passed, Pending], false),
        ];
        for &(state, runs, valid) in cases {
            check(&started(state, runs), valid);
        }
    }
}
