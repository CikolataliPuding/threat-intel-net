# ADR-002: Event-driven asynchronous communication between components

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-13
- **Decision owner:** Infrastructure and sensors (Role 2)
- **Related requirements:** FR-02, NFR-01, NFR-02, NFR-04, NFR-06, NFR-12

## Context
Sensors, the analysis engine, the action agent and the panel run as separate containers
(Section 7.2). The way they hand events, decisions and commands to each other is constrained by:

- **Engine outages.** NFR-02 requires zero event loss while the analysis engine is down for
  5 minutes (QS-02: both instances stopped, 500 events produced, 500/500 processed). Section 21
  lists "both engine instances down" as a failure mode in which events must accumulate, not
  disappear.
- **Rolling updates.** NFR-06 / QS-06 require zero event loss and zero processing interruption
  while the engine is rolled out under attack. Section 18.3 replaces `engine-a` and `engine-b`
  one at a time, and Section 18.4 lets an instance stop with messages still in flight; those
  messages must reach the other instance.
- **Peak load.** NFR-12 / QS-12 require 200 events/s sustained and 1000 events/s for 60 s without
  loss. Section 23 states that the queue absorbs the peak, so producers cannot be paced by the
  engine's processing speed.
- **Sensor scaling.** NFR-04 / QS-04 require going from 3 to 10 sensors without code changes, and
  Section 18.1 adds new sensors and sensor types with no restart of any other component.
- **Latency.** NFR-01 sets detection→block at mean < 10 s, p95 < 15 s; whatever mechanism is
  chosen must stay inside that budget.

## Considered Alternatives
1. **Synchronous REST calls** — each sensor agent POSTs every event to the engine; the engine
   calls the action agent the same way.
   - Pros: immediate feedback; the sender knows at once whether the event was accepted.
   - Cons: tight coupling, because every sensor must know the engine's address and every engine
     instance must be reachable while it is being replaced (Section 18.3); events are lost while
     the engine is down unless every sensor implements its own retry and its own local queue,
     which turns each sensor agent into a small message broker; a 1000 events/s peak (NFR-12) is
     pushed straight onto the engine, since there is nothing between producer and consumer to
     absorb it.
2. **Publish-Subscribe through a message broker** — sensor agents publish `RawEvent`s and
   heartbeats to a topic exchange; the engine consumes durable queues; decisions, actions,
   alerts and policy reloads travel on their own exchanges and queues (Section 11).
   - Pros: temporal and spatial decoupling between sensors and the engine (Section 7.4);
     durable queues hold events while the engine is down or being rolled out; two engine
     instances compete on the same queue (Section 18.2, ADR-012); new sensors only need
     credentials and a routing key (Section 12.2), not a change in any consumer.
   - Cons: an additional infrastructure component to run and secure; delivery is at-least-once,
     so consumers must tolerate duplicates; no direct reply to the sender.

## Decision
Publish-Subscribe through a message broker, because it is the only alternative in which an
engine outage, a rolling update or a load peak leaves events waiting in a queue instead of
losing them, without every sensor having to build its own retry and queueing.

The concrete broker is chosen in ADR-003; this ADR fixes only the communication style and the
delivery rules that every producer and consumer follows (Section 11):

- **Persistent messages:** every message is published with `delivery_mode=2` to durable queues.
- **Manual ack:** consumers ack only after the result has been written to the database;
  `prefetch_count=20`.
- **Write first, then publish, ack last** (Sections 13.5 and 21): if any step fails no ack is
  sent and the message is redelivered.
- **Publisher confirms:** the sensor agent and the engine treat a message as sent only after the
  broker confirms it; without a confirm the sensor agent writes the message to its local buffer
  (FR-02). When the queue is full the publish is rejected and the agent also switches to its
  buffer (ADR-016).

## Consequences
- Positive:
  - Engine outages and rolling updates do not lose events: unacked messages stay in the queue
    and are redelivered to the other instance (Section 18.4); accumulated events are processed
    on startup (Section 21).
  - PostgreSQL being unreachable produces backpressure instead of loss: the engine sends no ack
    and messages stay in the queue (Section 21).
  - Producers do not know their consumers: adding sensors (NFR-04) or engine instances
    (ADR-012) changes no other component.
  - Broker outages are covered at the edge: sensor agents buffer on local disk and drain the
    buffer in order when the connection returns (FR-02, Section 21).
- Negative / accepted trade-off:
  - At-least-once delivery produces duplicates. They are handled by idempotency: `event_id` and
    `command_id` are UNIQUE in the database and a repeated message is silently acked
    (Section 11; Section 34, Rule 7).
  - The broker is a single point of failure in the prototype; upgrading or restarting it
    requires downtime, and uninterrupted operation would need clustering, which is out of scope
    (Sections 18.1 and 18.5). The sensor agents' local buffer covers only short broker outages.
  - The action agent → gateway channel proposed in ADR-020 (#96, Proposed) is a deliberate
    synchronous exception: the action agent calls the gateway's command receiver over HTTP on
    `mgmt_net` rather than through the broker.
  - No synchronous feedback to the sender; outcomes are observed through the `decisions` and
    `alerts` exchanges and the panel.
- Affected quality attributes: Fault tolerance (+, NFR-02), availability during change
  (+, NFR-06), capacity (+, NFR-12), scalability (+, NFR-04), performance (−, an extra hop on
  the detection→block path, bounded by NFR-01), operational complexity (−, one more component to
  run and secure).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: QS-01 shows that broker hops push detection→block time
  past the NFR-01 limits; or QS-02, QS-06 or QS-12 measure event loss that cannot be attributed
  to configuration (queue length, buffer size, ADR-016).
