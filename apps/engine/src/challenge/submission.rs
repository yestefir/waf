use super::*;

impl BehaviorPatch {
    pub(super) fn apply(self, behavior: &mut Behavior) {
        macro_rules! update {
            ($($field:ident),+ $(,)?) => { $(
                if let Some(value) = self.$field {
                    behavior.$field = value;
                }
            )+ };
        }
        update!(
            elapsed_ms,
            visible_ms,
            pointer_events,
            pointer_travel,
            touch_events,
            target_hits,
            focus_changes,
            viewport,
            interaction_mode,
            webdriver,
            screen_w,
            screen_h,
        );
        if let Some(value) = self.plugins {
            behavior._plugins = value;
        }
        if let Some(value) = self.languages {
            behavior._languages = value;
        }
        if let Some(value) = self.concurrency {
            behavior._concurrency = value;
        }
    }
}

impl<'de> Deserialize<'de> for BehaviorPatch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BehaviorVisitor;

        impl<'de> Visitor<'de> for BehaviorVisitor {
            type Value = BehaviorPatch;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a challenge behavior object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<BehaviorPatch, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut patch = BehaviorPatch::default();
                while let Some(key) = map.next_key::<String>()? {
                    let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                    if raw.get().trim() == "null" {
                        continue;
                    }
                    macro_rules! decode {
                        ($field:ident, $type:ty) => {
                            patch.$field = Some(
                                serde_json::from_str::<$type>(raw.get())
                                    .map_err(A::Error::custom)?,
                            )
                        };
                    }
                    let field = BEHAVIOR_FIELDS
                        .iter()
                        .find(|field| waf::module::go_json_field_eq(&key, field));
                    match field.copied() {
                        Some("elapsed_ms") => decode!(elapsed_ms, i64),
                        Some("visible_ms") => decode!(visible_ms, i64),
                        Some("pointer_events") => decode!(pointer_events, i64),
                        Some("pointer_travel") => decode!(pointer_travel, i64),
                        Some("touch_events") => decode!(touch_events, i64),
                        Some("target_hits") => decode!(target_hits, i64),
                        Some("focus_changes") => decode!(focus_changes, i64),
                        Some("viewport") => decode!(viewport, String),
                        Some("interaction_mode") => decode!(interaction_mode, String),
                        Some("webdriver") => decode!(webdriver, bool),
                        Some("screen_w") => decode!(screen_w, i64),
                        Some("screen_h") => decode!(screen_h, i64),
                        Some("plugins_len") => decode!(plugins, i64),
                        Some("languages") => decode!(languages, i64),
                        Some("hardware_concurrency") => decode!(concurrency, i64),
                        _ => return Err(A::Error::unknown_field(&key, BEHAVIOR_FIELDS)),
                    }
                }
                Ok(patch)
            }
        }

        deserializer.deserialize_map(BehaviorVisitor)
    }
}

pub(super) const BEHAVIOR_FIELDS: &[&str] = &[
    "elapsed_ms",
    "visible_ms",
    "pointer_events",
    "pointer_travel",
    "touch_events",
    "target_hits",
    "focus_changes",
    "viewport",
    "interaction_mode",
    "webdriver",
    "screen_w",
    "screen_h",
    "plugins_len",
    "languages",
    "hardware_concurrency",
];

impl Behavior {
    pub(super) fn valid(&self) -> bool {
        [self.screen_w, self.screen_h]
            .iter()
            .all(|value| *value == 0 || *value >= 200)
            && (500..=FRESH_MS).contains(&self.elapsed_ms)
            && (250..=FRESH_MS).contains(&self.visible_ms)
            && self.visible_ms <= self.elapsed_ms + 100
            && self.visible_ms * 3 >= self.elapsed_ms
            && (1..=2).contains(&self.target_hits)
            && (0..=5).contains(&self.pointer_travel)
            && (0..=10000).contains(&self.pointer_events)
            && (0..=100).contains(&self.touch_events)
            && (0..=100).contains(&self.focus_changes)
            && matches!(self.viewport.as_str(), "small" | "large")
            && match self.interaction_mode.as_str() {
                "pointer" => self.pointer_events > 0,
                "touch" => self.touch_events > 0 || self.pointer_events > 0,
                "keyboard" => true,
                _ => false,
            }
    }
}

impl<'de> Deserialize<'de> for Submission {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SubmissionVisitor;

        impl<'de> Visitor<'de> for SubmissionVisitor {
            type Value = Submission;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a challenge proof object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Submission, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut submission = Submission::default();
                while let Some(key) = map.next_key::<String>()? {
                    let field = ["token", "nonce", "target_id", "behavior"]
                        .into_iter()
                        .find(|field| waf::module::go_json_field_eq(&key, field));
                    match field {
                        Some("token" | "nonce" | "target_id") => {
                            let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                            if raw.get().trim() == "null" {
                                continue;
                            }
                            let value = serde_json::from_str::<String>(raw.get())
                                .map_err(A::Error::custom)?;
                            match field {
                                Some("token") => submission.token = value,
                                Some("nonce") => submission.nonce = value,
                                _ => submission.target_id = value,
                            }
                        }
                        Some("behavior") => {
                            let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                            if raw.get().trim() != "null" {
                                serde_json::from_str::<BehaviorPatch>(raw.get())
                                    .map_err(A::Error::custom)?
                                    .apply(&mut submission.behavior);
                            }
                        }
                        _ => return Err(A::Error::unknown_field(&key, SUBMISSION_FIELDS)),
                    }
                }
                Ok(submission)
            }
        }

        deserializer.deserialize_map(SubmissionVisitor)
    }
}

pub(super) const SUBMISSION_FIELDS: &[&str] = &["token", "nonce", "target_id", "behavior"];
