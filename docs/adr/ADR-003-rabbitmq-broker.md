# ADR-003: RabbitMQ as message broker

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-18
- **Decision owner:** Infrastructure and sensors (Role 2)
- **Related requirements:** NFR-01, NFR-12

## Context
ADR-002 decided that components communicate through a message broker (Publish-Subscribe); the
reasons for an asynchronous model are not repeated here, see ADR-002. This ADR chooses the
broker. The choice is constrained by what the rest of the specification already expects the
broker to do:

- **Per-message manual ack and redelivery.** Consumers ack only after the result is written to
  the database, with `prefetch_count=20` (Section 11). A message an engine instance did not finish
  within the 20 s shutdown window stays unacked and is redelivered to the other instance
  (Section 18.4); two instances compete on the same queue (Section 18.2, ADR-012). If PostgreSQL
  is unreachable the engine sends no ack and messages stay in the queue (Section 21). Poison
  messages go to a `*.dlq` queue after 3 failed attempts (Section 11).
- **Topic exchange and routing keys.** Sensor agents publish to the `threatnet.events` topic
  exchange with routing key `event.<sensor_type>.<event_type>`; `raw-events` is bound to
  `event.#`; heartbeats use `sensor.heartbeat.<sensor_id>`; `decisions`, `config.reload` and
  `alerts` are fanout exchanges (Section 11).
- **Per-sensor identity and topic authorization.** Every sensor has its own broker user, may only
  write to `threatnet.events`, is restricted by topic authorization to `event.<own sensor_type>.*`
  and `sensor.heartbeat.<own sensor_id>`, and has no read permission (Section 12.2, T-01).
- **`user_id` verification.** The broker itself verifies that the AMQP `user_id` property equals
  the connection user; the engine then compares it with the `sensor_id` in the body (Section 12.2,
  T-12).
- **Overflow policy.** `raw-events` uses `x-max-length` with `x-overflow: reject-publish`; a
  rejected publish makes the agent switch to its local buffer (Section 11, ADR-016, T-08).
- **Publisher confirms.** The sensor agent and the engine treat a message as sent only after the
  broker confirms it; without a confirm the message goes to the buffer (Section 11).
- **TLS.** All connections use `amqps`, with a least-privilege user per service (Section 11, T-05).
- **Capacity.** NFR-12 / QS-12 require 200 events/s sustained and a peak of 1000 events/s for 60 s
  without loss, with the queue buffering the peak (Section 23); NFR-01 bounds the detection→block
  time that includes the broker hops (QS-01).

## Considered Alternatives
1. **Kafka** — pros: replay of retained messages, long retention, high throughput. Cons:
   consumption is tracked by partition and offset rather than by per-message ack, so the
   "ack after the database write, redeliver what is unacked" rule (Sections 11, 18.4) would have
   to be rebuilt on top of offsets; the number of competing consumers (ADR-012) is limited by the
   partition count; heavy operational cost for a single-machine prototype (Section 6: Docker
   Compose, whole system on one machine).
2. **MQTT** — pros: lightweight and suited to IoT/edge producers such as sensor agents. Cons:
   the protocol has no application-controlled "ack after the database write" (QoS
   acknowledgements confirm delivery, not processing), competing consumers exist only as MQTT 5
   shared subscriptions, and durable queue limits and per-user topic authorization depend on the
   chosen broker product, so Sections 11 and 12.2 would be tied to broker-specific extensions.
3. **RabbitMQ** — durable queues, per-message manual ack with redelivery, topic and fanout
   exchanges, per-user topic authorization, `user_id` verification, `x-max-length` with
   `reject-publish`, publisher confirms and `amqps` are the mechanisms Sections 11 and 12.2 are
   written against; each requirement in the Context is met by a broker feature rather than by
   application code.

## Decision
RabbitMQ 3.x (Section 6), because it is the only alternative that provides every delivery,
routing and authorization mechanism required by Sections 11 and 12.2 directly.

## Consequences
- Positive:
  - The rules of Section 11 (persistent messages, manual ack, `prefetch_count=20`, DLQ after
    3 attempts, publisher confirms, `reject-publish` overflow, TLS) are implemented as broker
    configuration, not application code.
  - The identity model of Section 12.2 (one user per sensor, write-only permission, topic
    authorization per routing key, broker-side `user_id` check) is enforced by the broker, so a
    fake or impersonating sensor is rejected before its events reach the engine (T-01, T-12).
  - Unacked messages are redelivered to the other engine instance, which supports rolling updates
    and graceful shutdown (Sections 18.3, 18.4).
- Negative / accepted trade-off:
  - No replay of the message stream: an acked message leaves the queue (Section 11), so
    re-processing history must start from the `events` table (Section 15). This is unrelated to
    the replay demo mode of FR-18 (`attack-sim`).
  - Single node in the prototype: a broker upgrade requires downtime (Sections 18.1, 18.5); while
    the broker is unreachable sensor agents buffer on local disk, which covers only short outages
    (Sections 18.5, 21).
  - Uninterrupted broker operation would need clustering and quorum queues; both are out of scope
    (Section 18.5).
- Affected quality attributes: security (+, broker-enforced per-sensor identity and TLS),
  fault tolerance (+, redelivery of unacked messages), capacity (+, queue buffers the peak, to be
  confirmed by QS-12), availability (−, single broker instance), modifiability of the data path
  (−, no stream replay).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: QS-12 measures event loss or a bottleneck caused by the
  queue; or replay of the message stream becomes a real requirement.
