//! Deterministic, biased future race helper for Temporal workflows.
//!
//! Always polls `first` before `second` so `detect_nondeterministic_futures(true)`
//! is strictly satisfied without pulling `futures` or `tokio` into `tsf-workflows` (ADR-0010).

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

/// Outcome of [`race_biased`], preserving strict poll-order determinism.
pub(crate) enum RaceOutcome<A, B> {
    First(A),
    Second(B),
}

/// Deterministically race two futures, always polling `first` before `second`.
pub(crate) async fn race_biased<F1: Future, F2: Future>(
    first: F1,
    second: F2,
) -> RaceOutcome<F1::Output, F2::Output> {
    let mut first = pin!(first);
    let mut second = pin!(second);
    poll_fn(|cx| {
        if let Poll::Ready(a) = first.as_mut().poll(cx) {
            return Poll::Ready(RaceOutcome::First(a));
        }
        if let Poll::Ready(b) = second.as_mut().poll(cx) {
            return Poll::Ready(RaceOutcome::Second(b));
        }
        Poll::Pending
    })
    .await
}
