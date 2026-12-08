//! Numeric hygiene for VL-reported scores: clamp what the model returns, never invent it.

use serde::Deserialize;
use serde_json::Value;

/// `deserialize_with` target for every score field in [`super::model`]: clamps a number to
/// 0..=100 and keeps `None` for null / non-numeric input, so a score the model did not give
/// never arrives as an earned-looking 0.
pub fn de_clamped_score<'d, D>(deserializer: D) -> std::result::Result<Option<u8>, D::Error>
where
    D: serde::Deserializer<'d>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(score_of(&value).map(clamp_score))
}

fn score_of(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|v| v.round() as i64)),
        Value::String(text) => text.trim().parse::<f64>().ok().map(|v| v.round() as i64),
        _ => None,
    }
}

/// Scores below 0 and above 100 are out of the prompt's range; both are clipped, not rejected,
/// because a rater that overshoots is still describing a real page.
pub fn clamp_score(raw: i64) -> u8 {
    raw.clamp(0, 100) as u8
}

/// Maps a clamped 0..=100 score onto the grade vocabulary the system prompt asks for.
pub fn grade_for(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
}
