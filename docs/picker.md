# Picker

Decided 2026-10-15. Slice 5 implements this; the README explains it with a worked
example once it ships.

## Problem

N Claude Max or Ultra accounts (never Pro), each with a rolling 5h window (verified Ultra
accounts have none, and a missing window never binds), a weekly window with its own reset
time, and per-model weekly windows. Weekly quota left unused at reset is gone. Goal: never
hit a limit, waste as little weekly quota as possible, never flap.

## Rule

Per account, for every window the user actually uses (5h, weekly, the per-model weekly
windows of the models in use): `used` in 0..1 and `resets_at`.

Disabled accounts are never targets. A disabled active account bypasses cooldown and
uses the urgent threshold path in rules 3 and 4.

1. Eligible: every used window is at least `hysteresis` below `threshold`
   (defaults 0.10 and 0.90, so under 0.80).
2. Rank eligible accounts by soonest weekly reset (FEFO: first expired, first out).
   Resets within `tie` (1h) of each other: the user's priority order wins, then more
   weekly headroom.
3. Switch when, outside the `cooldown` (5 min; bypassed when the active account is at
   its limit):
   - the active account's binding window (its highest `used`) reaches `threshold`, or
   - an eligible account's weekly reset is at least `tie` sooner than the active one's, or
   - an eligible account's weekly reset is within `tie` of the active one's and it has a
     strictly higher priority (one-way, so it cannot flap).
4. The active account at or over `threshold` with nothing eligible:
   - another account still under `threshold` (inside the hysteresis band): move to the
     one with the most weighted headroom on its binding window;
   - every account at or over `threshold`: move to the account whose binding window
     resets first, if it resets at least 5 min sooner than the active one's.
   A switch from the reset trigger (not usage at `threshold`, not rule 4) waits until no
   Claude session is mid-turn: each account has its own prompt cache, so a switch costs
   every open session one uncached request, and an idle session's cache has often
   expired anyway. Ceiling: sessions that never go idle defer it until the active
   account reaches `threshold`.
5. Refresh the chosen candidate's usage before acting (it may have been used elsewhere,
   such as a VPS on a setup-token) and re-run the rule on the fresh numbers.

A `resets_at` already in the past is never "soonest": every window goes through
`usage.Effective` first, which rolls a past weekly reset forward by whole weeks (weekly
windows advance exactly 7 days) and turns a past 5h reset into used 0 with an unknown
reset. Unknown sorts last.

## Why

- FEFO is the standard issuing rule for perishable stock: it minimises expiry waste.
- One ranking axis with one one-way margin. claude-swap measured 47 credential rewrites
  in 3.9h when two ranking axes mixed (`autoswitch.py`, `_recovery_is_useful`).
- Threshold, hysteresis and cooldown match claude-swap's defaults (90, 10, 300s).
- Pace (`used - elapsed/week`) is display only in `status`. As a trigger it would move
  off the soonest-resetting account and waste the quota about to expire; every other
  case is already covered by rule 2.

## Priority

The user may rank accounts (`fasthands priority work personal`, stored in accounts.json;
unranked accounts sort after ranked ones). Priority only breaks FEFO ties: it decides
between accounts whose weekly resets fall within `tie` of each other, ahead of the
headroom comparison. It never overrides an earlier reset, so it costs no expiring
quota. Decided 2026-10-15 (user's call, "1. yeah") over "priority first", which would
let other accounts' weekly quota expire unused while the preferred one has room.

Ceiling: with resets hours apart the tie rarely applies, so the preferred account is
not guaranteed to be the one in use.

## Mixed plans

Accounts can be Max (tier `max_5x`) or Ultra (tier `max_20x`), so tiers can mix.
FEFO ordering (rule 2) and eligibility (rule 1) need no change: each account's own
quota expires on its own reset, and its own `used` fraction says whether it has room.
Only cross-account headroom comparisons (the tie-break in rule 2) must weight `1 - used`
by plan size, read from `rateLimitTier` (stored per account since slice 4a): Max 5,
Ultra 10, their weekly usage against Pro (https://claude.com/pricing). The 20 in the tier
name described the old 5h window, not the week. With every account on one tier the weights cancel out.

Ceiling: those weights are the advertised multipliers, not measured capacity. An unknown
tier counts as 1 and is shown as `-` in `status`.

## Sources

- FEFO: https://www.shipbob.com/blog/fefo/
- claude-swap autoswitch (realiti4/claude-swap at 7d30991, src/claude_swap/autoswitch.py)
- Budget pacing: https://arxiv.org/pdf/1506.05851
- Limit-aware routing: https://docs.litellm.ai/docs/routing
