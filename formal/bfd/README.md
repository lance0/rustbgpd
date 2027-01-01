# BFD model

Run `just check-bfd` from the repository root to check the [model](Bfd.tla) of two BFD ends on one path. It asks whether losses, timer changes, polls, restarts and shutdowns can take a working session down, leave a dead one up, or give the peer manager a wrong report. This is a local check, not a CI gate.

Use Java (tested with OpenJDK 21), Bash and GNU coreutils. The recipe downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256, or uses `TLA2TOOLS_JAR` offline with the same check. Two TLC runs go at a time, each with four workers, a 1 GiB heap and a 300-second timeout.

## Where the rules come from

The rules for a session come from RFC 5880. The properties in the next section follow from them, unless a row here names another source.

| Rule | Source |
|---|---|
| A session comes up in three steps, and each end follows the state it hears. AdminDown takes the other end down. | §6.2, §6.8.6 |
| A nonzero Your Discriminator selects the session. Zero is valid only from an end that is Down or AdminDown. | §6.8.6 |
| An end sends at the slower of its own interval and the one that the other end asks for. Zero asks for no packets. | §6.8.7 |
| The detection time is the other end's multiplier times the slower of the two intervals in that direction. | §6.8.4 |
| Crossing Up in either direction requires a Poll when the advertised Desired Min TX changes. Finish the old Poll and wait for an accepted packet with F clear. Detection timeout resets discovery. In either case, wait two seconds from the last Poll send before starting a new sequence. | §6.5, §6.8.3 |
| A Poll ends at a Final only after a periodic Poll has been sent for that interval; before that it stays pending. While Up, a slower transmit interval and a shorter detection time wait for the Final. Local administrative retirement sends `AdminDown` and no Poll. | §6.5, §6.8.3 |
| A state or learned-discriminator change sends one extra Control packet, unless the peer asked for silence or a local Poll is pending or active. A received Poll always gets one immediate P-clear Final; it carries any pending change instead of adding another packet. | §§6.5, 6.8.7 |
| A changed transmit interval counts from the last successful send, including a Final on the same input; extra packets do not move the periodic schedule. | §6.8.3 |
| Outside Up, the advertised transmit interval is at least one second. | §6.8.3 |
| After a detection time without packets, an end forgets the other's discriminator and its requested interval. | §6.8.1, §6.8.18 |
| After a shutdown the model repeats AdminDown for the other's detection time. It does not cover longer windows cut short by the runtime's five-minute cap. | §6.8.16 |
| The other end's shutdown is not a failure, and only a session that was Up can fail (`ShutdownIsNotFailure`, `FailureOfUp`). | RFC 5882 §3.2, §4.2 |
| Each change gives one event, and a session settles (`OneEvent`, `Settles`). | Internal consistency; no outside source |

One rule is stricter than the RFC. An end in Init or Up accepts a zero Your Discriminator only with the My Discriminator that it already knows. RFC 5880 §6.8.6 does not ask for that; it keeps a forged packet from taking the session down. BIRD 2.20.1 and 3.4.1 check this while the session is Up, and GoBGP 4.12.0 once it has learned the discriminator.

## What is checked

Both ends follow `rustbgpd-bfd`. The second one may also do what rustbgpd never does itself, because a peer may: change its timers while Up, hold the session down with a requested interval of zero, take the passive role, and use Demand mode.

A packet takes less than one tick. It may be lost, repeated or, in one run, overtaken by later packets, a direction may go dead and come back, and a sender on the link may forge a packet. Each end may restart with a new discriminator, or shut BFD down and enable it again.

| Property | Meaning |
|---|---|
| `DeadPathDetected` | An end in Init or Up never goes longer than the negotiated detection time without a valid packet. |
| `NoFalseDown` | A session leaves Up only after a restart, a shutdown, a dead direction, or two packets lost in a row. The multiplier is 3. A timer change, a poll, a repeated or a forged packet is not a reason. |
| `Settles` | Once events stop, two running ends on a working path are Up, with their polls finished and their configured timers in use, and stay there. |
| `SlowerWhenAllowed` | An end never sends more slowly than the other end's detection time assumes. |
| `SlowUnlessUp` | Unless it is Up, an end neither uses nor advertises an interval below one second. |
| `PollOnRateChange` | Entering or leaving Up schedules a fresh Poll if the advertised interval changes. Local AdminDown retires the Poll. No packet is both a Poll and a Final. |
| `PollSeparated` | No Poll is in flight while waiting for the F-clear packet after a Final. |
| `PollReplyMatches` | Each Final that would complete a Poll answers that sequence. A model-only ID alternates on each new Poll and is echoed by its Final. |
| `ShutdownIsNotFailure` | If the path works, the other end's shutdown is never reported as a failure, even if one packet is lost. |
| `FailureOfUp` | A failure is reported only if the session was Up. |
| `OneEvent` | Each change of the state, or of the shutdown as its cause, gives exactly one event with the old and the new state. Nothing else gives one. |

The model ends at the event. What the peer manager does with it is not covered here.

| Run | Events |
|---|---|
| `recovery`: an ordinary Init between two Finals and a lost periodic send | Fixed prefix, then both delivery orders |
| `losses`: losses, dead directions, restarts, shutdowns and timer changes | 2 |
| `timers`: timer changes and losses only | 3 |
| `repeats`: repeated and forged packets, restarts and shutdowns between two rustbgpd ends | 2 |
| `demand`: the other end uses Demand mode; no single losses | 2 |
| `overtaken`: one packet arrives after any number of later ones; shutdowns between two rustbgpd ends | 2 |
| `held`: the other end is passive and may hold the session down | 2 |
| `settles`, `settles-held`: `Settles` for `losses` and `held` | 2 |

There is no trace-length cutoff, and the recipe fails if any action is never taken. Two ticks stand for the one-second floor and for a slow interval, one tick for the configured interval. Each end counts ticks since its last successful send (capped at the slow interval) so a changed interval can be anchored there.

`Superseded` means an older Poll is in flight and another change needs a Poll. With `gap` set, `Idle` and `Pending` correspond to `Answered` and `Deferred` in the session. Periodic packets go out with P clear until both `gap` clears and `wait` reaches zero. Each successful Poll resets `wait` to four ticks. The fixed `recovery` trace uses the same send and receive steps but lets the round trip exceed one slow interval.

The recipe then removes one rule at a time through `Dropped`. TLC must report the named property and exit with status 12, or 13 for `Settles`, so a parse error, a timeout or another violation fails the run.

| Rule removed | Violates |
|---|---|
| After a timeout the other end's requested interval goes back to its initial value | `Settles` |
| Returning to the slow transmit rate starts a Poll | `PollOnRateChange` |
| Wait for a packet with F clear after a Final before starting another Poll | `PollSeparated` |
| Wait two seconds from the last Poll send, even after a packet with F clear | `PollReplyMatches` |
| An event names the previous state, so a timeout in Init is not a failure of Up | `FailureOfUp` |
| AdminDown repeats for a detection time | `ShutdownIsNotFailure` |
| An end in Init or Up accepts a zero Your Discriminator only from the end that it knows | `NoFalseDown` |
| A shutdown that arrives while the session is already Down is reported | `OneEvent` |
| An `Up` that arrives after AdminDown does not end the shutdown | `ShutdownIsNotFailure` |
| A timeout forgets the other end's discriminator | `Settles` |
| An end that is not Up slows to one packet per second | `SlowUnlessUp` |
| A slower interval waits for the Final | `SlowerWhenAllowed`, `NoFalseDown` |
| A shorter detection time waits for the Final | `NoFalseDown` |
| A Poll is answered with a Final | `Settles` |
| A packet for another discriminator is discarded | `DeadPathDetected` |
| A discarded packet does not restart the detection timer | `DeadPathDetected` |

## Action map

TLC checks the model, not the Rust code. This table is a mapping made by hand from reading the code, and nothing checks it. Review it when these functions change. Session functions are in `crates/bfd/src/session.rs` and actor functions in `src/bfd_runtime.rs`.

| Model | Implementation |
|---|---|
| `Fresh`, `Restart`, `Enable` | `Session::new`, `start_session`, `reconcile` |
| `Accept`, `Known` | the checks at the start of `Session::on_packet`, `admits_zero_your_discriminator`; `scoped_demux_target` and `Actor::on_packet` |
| `OnPacket`, `After`, `UpdateTx` | `Session::on_packet`, `apply_fsm`, `update_tx` |
| `OnTransmit`, `Packet` | `on_tx_timer`, `build_packet`; `Actor::send` and `poll_sent` for `Sent` |
| `OnTimeout` | `on_detect_timer`; the end of an `AdminDownLinger` in `fire_due_timers` |
| `Floor`, `Wanted`, `Sync` | `slow_or_fast`, `desired_tx_interval`, `sync_tx_timer`; the actor bases a changed `Tx` deadline on the last successful send |
| `DetectTime` | `detect_time_us` |
| `OnShutdown` | `administratively_down`, `admin_down_and_remove`, `schedule_linger` |
| `Change`, `Failure` | `Action::StateChanged`, `apply_actions`; `BfdStateChange::is_genuine_down` for a non-strict neighbor |
| `Transmit`, `Timeout`, `Tick` | `fire_due_timers`, `next_timer_sleep`; `Tick` ages the last successful send |
| `Retime`, `Hold`, `Release`, `Verify` | the other end only |
| `Deliver`, `Lose`, `Cut`, `Mend`, `Repeat`, `Forge`, `Overtake`, `ArriveLate` | the network |

## Left out

- `NoFalseDown`, `SlowerWhenAllowed` and `PollReplyMatches` when packets can arrive arbitrarily late. An old Down or Init can change session state, an old interval can mislead the peer, and a Final delayed beyond two seconds can be mistaken for a new reply. The wire has no sequence ID.
- Demand mode at our end. rustbgpd answers Polls but ignores the Demand bit: it keeps sending periodic packets where §6.8.6 tells it to stop. That costs packets and nothing else.
- Jitter. The model sends as late as the interval allows. With a multiplier of 1 the RFC requires more jitter than rustbgpd applies, but the configuration accepts 2 or more.
- An end that enables BFD again before its AdminDown has got through. The new session ends the old one's packets, so the other end may time out and report a failure.
- A shutdown from Down. It sends a single AdminDown, since the other end is not Up unless the path already failed.
- The event channel, which keeps only the latest change of each neighbor, and the level reports that a reload adds.
- Strict mode, where a timeout in Init counts as a failure too.
- Echo, authentication, multipoint, the clamp on how far the peer's Desired Min TX can extend our detection time, and the five-minute cap on post-removal `AdminDown` retries.
- Interface scopes, sockets and encapsulation: a packet from the wrong interface, port or hop limit never reaches the session. The model treats packet loss as occurring after a successful send, not as a local send error.
- Time finer than a tick, and an actor that falls behind.
