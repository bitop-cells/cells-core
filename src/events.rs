//! Validation for feed-scoped event pages. Cursors determine order even if the clock regresses.
use serde::{Deserialize, Serialize};

pub const LIMIT: usize = 32;
pub const MAX: u64 = (1 << 53) - 1;
pub const BYTES: usize = 16384;

pub fn key(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn position(cursor: &str, feed: &str) -> Option<u64> {
    let (prefix, digits) = cursor.split_once('.')?;
    if prefix != feed
        || !key(feed)
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&n| n <= MAX)
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub cursor: String,
    pub at: u64,
    pub operation_id: String,
    pub action: String,
    pub state: String,
    pub cell_id: Option<String>,
}

impl Event {
    fn valid(&self) -> bool {
        (1..=MAX).contains(&self.at)
            && key(&self.operation_id)
            && self
                .cell_id
                .as_deref()
                .is_none_or(|id| id.strip_prefix("c-").is_some_and(key))
            && match (self.action.as_str(), self.state.as_str()) {
                ("create" | "run", "pending" | "refused") => self.cell_id.is_none(),
                ("create" | "run", "unconfirmed") => true,
                ("create" | "run", "ok")
                | ("exec" | "get" | "put", "pending" | "ok" | "unconfirmed")
                | ("stop" | "start" | "delete", "pending" | "ok" | "unconfirmed" | "refused") => {
                    self.cell_id.is_some()
                }
                _ => false,
            }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub cursor: String,
    pub events: Vec<Event>,
    pub more: bool,
}

impl Page {
    pub fn valid(&self, feed: &str, after: u64, limit: usize) -> bool {
        if after > MAX
            || !(1..=LIMIT).contains(&limit)
            || self.events.len() > limit
            || (self.more && self.events.len() != limit)
        {
            return false;
        }
        let mut last = after;
        for event in &self.events {
            last += 1;
            if position(&event.cursor, feed) != Some(last) || !event.valid() {
                return false;
            }
        }
        position(&self.cursor, feed) == Some(last) && (!self.more || last < MAX)
    }

    pub fn parse(bytes: &[u8], feed: &str, after: u64, limit: usize) -> Option<Self> {
        if bytes.len() > BYTES {
            return None;
        }
        // Decode the original bytes first so duplicate fields cannot be collapsed by Value.
        let page: Self = serde_json::from_slice(bytes).ok()?;
        if !page.valid(feed, after, limit) {
            return None;
        }
        // Derived Deserialize also accepts positional arrays and omitted nullable fields.
        let original: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        (original == serde_json::to_value(&page).ok()?).then_some(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FEED: &str = "0123456789abcdef0123456789abcdef";
    const OPERATION: &str = "fedcba9876543210fedcba9876543210";

    fn page(after: u64, count: usize) -> Page {
        Page {
            cursor: format!("{FEED}.{}", after + count as u64),
            events: (1..=count)
                .map(|i| Event {
                    cursor: format!("{FEED}.{}", after + i as u64),
                    at: 1,
                    operation_id: OPERATION.into(),
                    action: "create".into(),
                    state: "pending".into(),
                    cell_id: None,
                })
                .collect(),
            more: false,
        }
    }

    #[test]
    fn cursors_are_canonical_and_bound_to_a_feed() {
        assert_eq!(position(&format!("{FEED}.0"), FEED), Some(0));
        assert_eq!(position(&format!("{FEED}.{MAX}"), FEED), Some(MAX));
        assert_eq!(position(&format!("{FEED}.1"), OPERATION), None);
        assert_eq!(position(FEED, FEED), None);
        for bad in [
            FEED.to_uppercase(),
            FEED[..31].to_owned(),
            format!("{FEED}0"),
            format!("{}g", &FEED[..31]),
        ] {
            assert!(!key(&bad));
            assert_eq!(position(&format!("{bad}.1"), &bad), None);
        }
        for digits in ["", "00", "01", "+1", "-0", " 1", "1\n", "1.0", "١"] {
            assert_eq!(position(&format!("{FEED}.{digits}"), FEED), None);
        }
        assert_eq!(position(&format!("{FEED}.{}", MAX + 1), FEED), None);
        assert_eq!(
            position(&format!("{FEED}.18446744073709551616"), FEED),
            None
        );
    }

    #[test]
    fn pagination_respects_limits_and_the_end_of_the_feed() {
        let mut empty = page(MAX, 0);
        assert!(empty.valid(FEED, MAX, 1));
        assert!(!empty.valid(FEED, MAX - 1, 1));
        assert!(!empty.valid(FEED, MAX, 0));
        assert!(!empty.valid(FEED, MAX, LIMIT + 1));
        empty.more = true;
        assert!(!empty.valid(FEED, MAX, 1));

        let mut full = page(0, LIMIT);
        assert!(full.valid(FEED, 0, LIMIT));
        assert!(!full.valid(FEED, 0, LIMIT - 1));
        full.more = true;
        assert!(full.valid(FEED, 0, LIMIT));
        assert!(!full.valid(FEED, u64::MAX, LIMIT));
        let mut last = page(MAX - 1, 1);
        assert!(last.valid(FEED, MAX - 1, 1));
        last.more = true;
        assert!(!last.valid(FEED, MAX - 1, 1));
        assert!(!page(MAX, 1).valid(FEED, MAX, 1));
    }

    #[test]
    fn only_cursors_must_advance_in_order() {
        let mut p = page(7, 2);
        p.events[0].at = MAX;
        assert!(p.valid(FEED, 7, 3));
        assert!(!p.valid(FEED, 6, 3));
        p.more = true;
        assert!(!p.valid(FEED, 7, 3));
        assert!(p.valid(FEED, 7, 2));
        for cursor in [
            format!("{FEED}.7"),
            format!("{FEED}.9"),
            format!("{OPERATION}.8"),
        ] {
            p.events[0].cursor = cursor;
            assert!(!p.valid(FEED, 7, 2));
        }
        p.events[0].cursor = format!("{FEED}.8");
        p.cursor = format!("{FEED}.8");
        assert!(!p.valid(FEED, 7, 2));
    }

    #[test]
    fn action_and_state_determine_when_a_cell_is_required() {
        fn check(actions: &[&str], without_cell: &[&str], with_cell: &[&str]) {
            let mut p = page(0, 1);
            for &action in actions {
                p.events[0].action = action.into();
                for state in ["pending", "ok", "unconfirmed", "refused", "unknown"] {
                    p.events[0].state = state.into();
                    p.events[0].cell_id = None;
                    assert_eq!(p.valid(FEED, 0, 1), without_cell.contains(&state), "{p:?}");
                    p.events[0].cell_id = Some(format!("c-{FEED}"));
                    assert_eq!(p.valid(FEED, 0, 1), with_cell.contains(&state), "{p:?}");
                }
            }
        }
        check(
            &["create", "run"],
            &["pending", "unconfirmed", "refused"],
            &["ok", "unconfirmed"],
        );
        check(
            &["exec", "get", "put"],
            &[],
            &["pending", "ok", "unconfirmed"],
        );
        check(
            &["stop", "start", "delete"],
            &[],
            &["pending", "ok", "unconfirmed", "refused"],
        );
        check(&["unknown"], &[], &[]);
    }

    #[test]
    fn timestamps_and_identifiers_are_checked() {
        let mut p = page(0, 1);
        for at in [0, MAX + 1] {
            p.events[0].at = at;
            assert!(!p.valid(FEED, 0, 1));
        }
        p.events[0].at = 1;
        p.events[0].operation_id = OPERATION.to_uppercase();
        assert!(!p.valid(FEED, 0, 1));
        p.events[0].operation_id = OPERATION.into();
        p.events[0].state = "unconfirmed".into();
        for id in [
            FEED.to_owned(),
            format!("v-{FEED}"),
            format!("c-{}", FEED.to_uppercase()),
        ] {
            p.events[0].cell_id = Some(id);
            assert!(!p.valid(FEED, 0, 1));
        }
    }

    #[test]
    fn parse_requires_complete_named_objects_without_duplicate_fields() {
        let p = page(0, 1);
        let e = &p.events[0];
        let text = serde_json::to_string(&p).unwrap();
        let positional = json!([e.cursor, e.at, e.operation_id, e.action, e.state, e.cell_id]);
        assert_eq!(Page::parse(text.as_bytes(), FEED, 0, 1), Some(p.clone()));
        assert!(Page::parse(text.as_bytes(), FEED, 1, 1).is_none());
        for bad in [
            json!([p.cursor, p.events, p.more]).to_string(),
            json!({"cursor": p.cursor, "events": [positional], "more": false}).to_string(),
            text.replace(r#","cell_id":null"#, ""),
            text.replace(r#","more":false"#, ""),
            text.replace(r#""more":false"#, r#""more":false,"more":false"#),
            text.replace(r#""cell_id":null"#, r#""cell_id":null,"cell_id":null"#),
            text.replace(r#""more":false"#, r#""more":false,"extra":1"#),
            text.replace(r#""at":1"#, r#""at":1,"extra":1"#),
            format!("{text}{{}}"),
        ] {
            assert!(Page::parse(bad.as_bytes(), FEED, 0, 1).is_none(), "{bad}");
        }
    }

    #[test]
    fn size_limit_includes_original_whitespace() {
        let p = page(0, LIMIT);
        let mut bytes = serde_json::to_vec(&p).unwrap();
        bytes.resize(BYTES, b' ');
        assert_eq!(Page::parse(&bytes, FEED, 0, LIMIT), Some(p));
        bytes.push(b' ');
        assert!(Page::parse(&bytes, FEED, 0, LIMIT).is_none());
    }
}
