//! The one rate convention for the loop's gates and reports.

/// `num / den`, and 0 when `den` is 0. Every report states a rate's
/// denominator beside it, so an empty slice reads as 0 of 0, not as a miss.
#[must_use]
pub fn rate(num: usize, den: usize) -> f64 {
    if den == 0 {
        0.0
    } else {
        num as f64 / den as f64
    }
}
