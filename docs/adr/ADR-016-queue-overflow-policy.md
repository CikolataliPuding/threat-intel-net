# ADR-016: Queue length limit, `reject-publish` overflow and agent buffer

- **Status:** Accepted (2026-11-01, team lead); the numeric limits stay provisional until QS-12
- **Date:** 2026-10-31
- **Decision owner:** Infrastructure and sensors (Role 2)
- **Related requirements:** FR-02, NFR-02, NFR-12

## Context
ADR-002 decided that sensors and the engine communicate through a broker, and ADR-003 chose
RabbitMQ; neither is repeated here. This ADR decides what happens when events arrive faster than
the engine consumes them, so that the `raw-events` queue would keep growing. The choice is
constrained by:

- **Capacity.** NFR-12 / QS-12 require 200 events/s sustained and a peak of 1000 events/s for
  60 s without loss; "the queue buffers" the peak and queue depth must return to zero afterwards
  (Sections 23, 26). The design target is 10 sensors (Section 23).
- **Event flood.** T-08 (Section 19): a flood of events is a denial-of-service threat against the
  pipeline; its mitigations are a per-sensor rate limit in the agent, a queue length limit, the
  `prefetch` limit and a queue depth alert. Residual risk: Medium.
- **Engine outages.** NFR-02 / QS-02 require zero event loss while both engine instances are down
  for 5 minutes (500 events in the measured scenario); during that time the queue is the only
  consumer-side store (Section 21, ADR-012).
- **Sensor-side buffering already exists.** FR-02 requires the sensor agent to buffer events on
  local disk when the broker is unreachable and send them later. The buffer is bounded by
  `SENSOR_BUFFER_MAX_MB` (default `100`); when it fills up, the oldest `connection` events are
  dropped and their count is reported; when the connection returns, the buffer is drained in order
  (Sections 17.1, 21).
- **Publisher confirms.** The sensor agent and the engine treat a message as sent only after the
  broker confirms it; without a confirm the message goes to the buffer (Section 11).
- **Single broker.** RabbitMQ is a single instance in the prototype (Section 18.5); whatever the
  queue holds is held by that one node.
- **Observability.** `threatnet_queue_depth` and `threatnet_agent_buffer_bytes` are metrics
  (Section 22.4); queue depth > 5000 is an alert (Section 22.5).

## Considered Alternatives
1. **Unbounded queue** — no `x-max-length`; the broker accepts every event.
   - Pros: no event is ever rejected at the broker; simplest configuration; the agent buffer is
     needed only for broker outages.
   - Cons: under a sustained flood (T-08) the queue grows until the single broker runs short of
     memory or disk. RabbitMQ's resource alarm then blocks publishing connections, so every
     publisher stops, not only the flooding one: all sensor agents and the engine (which publishes
     decisions, alerts and `BlockCommand`s, Section 11). The failure moves from one queue to the
     whole messaging layer.
2. **`x-max-length` with `x-overflow: drop-head`** — the queue is bounded; when it is full the
   broker discards the oldest messages to make room.
   - Pros: the broker's resource use is bounded; publishers are never refused, so a sensor never
     has to fall back to its buffer.
   - Cons: the oldest events are lost silently, inside the broker. The publisher gets a positive
     confirm, so the sensor agent has no signal that anything was lost and cannot count or
     report it; the loss is invisible at the source. During an engine outage (QS-02) the dropped
     events are exactly the ones that waited longest. This contradicts NFR-12 ("without loss") and
     the "dropped and their count is reported" rule of Section 21.
3. **`x-max-length` with `x-overflow: reject-publish-dlx`** — the queue is bounded; a message that
   does not fit is dead-lettered instead of being enqueued.
   - Pros: the overflow is kept, not dropped, and can be inspected.
   - Cons: the publisher does not receive a negative confirm, so the sensor agent does not switch
     to its local buffer and keeps publishing at full rate; the overflow lands in a dead-letter
     queue, which is itself a queue that can fill up and needs its own limit; overflowed events
     would also be mixed with poison messages, which is what the `*.dlq` queues are for
     (Section 11); and draining them back into `raw-events` would be a manual step outside the
     pipeline.
4. **`x-max-length` with `x-overflow: reject-publish` + agent disk buffer** — the queue is
   bounded; when it is full the broker refuses the publish and the publisher receives a negative
   confirm; the sensor agent writes the event to its local buffer, exactly as during a broker
   outage, and resends it later.
   - Pros: the broker's resource use is bounded; overload is pushed back to the edge, where each
     sensor agent holds its own events on its own disk; the overload path and the broker-outage
     path of FR-02 are the same code path; the only point where events are dropped is the agent
     buffer, where the loss is counted and reported (Section 21).
   - Cons: see Consequences.

## Decision
Alternative 4, because it is the only one that bounds the broker's resource use without losing
events silently: overflow becomes backpressure on the sensor agents, which already have a bounded,
counted local buffer for broker outages (FR-02).

Concretely (Sections 11, 17.1, 21):

| Element | Rule |
|---|---|
| `raw-events` queue | Max length `RAW_EVENTS_MAX_LENGTH` (default `100000`) with overflow `reject-publish`, applied as a **RabbitMQ policy** (`max-length`, `overflow`, pattern `^raw-events$`) by the broker bootstrap, not as a queue argument: a queue argument is fixed at declaration, so changing the value after QS-12 would make the next declaration fail with `PRECONDITION_FAILED`, and the only way out would be deleting the queue with its contents. A policy can be changed on a running broker. The queue stays a quorum queue (Section 11) |
| Sensor agent publish | With publisher confirms; a negative confirm or a confirm that does not arrive → the event is written to the local buffer (`SENSOR_BUFFER_PATH`) |
| Agent buffer size | `SENSOR_BUFFER_MAX_MB` (default `100`) |
| Agent buffer full | The lowest-scoring events are dropped first (`connection`, `http_probe`), then the oldest event of any type; every drop is counted per type. The agent never stops reading the honeypot log (Section 21) |
| Agent buffer drain | Oldest first, retried with exponential backoff (the reconnect backoff), stopping at the first rejection; while the buffer is not empty, new events are appended to it instead of being published, so order is kept (Section 21) |
| Visibility | `threatnet_queue_depth`, `threatnet_agent_buffer_bytes`, `threatnet_agent_dropped_events_total{sensor_id, event_type}` (Section 22.4); queue depth > 5000 alert, and an alert whenever an agent drops a buffered event (Section 22.5). A rejected publish alone raises no alert |

The values `100000` and `100` MB are provisional; they are finalized after the load test
(Section 36, QS-12). See Open points.

## Consequences
- Positive:
  - The broker cannot be exhausted by `raw-events` alone: at about 1 KB per event (Section 23) a
    full queue holds roughly 100 MB of messages, so a flood (T-08) does not trigger a broker-wide
    publishing block for the other publishers.
  - Overload is visible at the source: a rejected publish is a negative confirm in the agent, and
    buffer fill is a per-sensor metric (`threatnet_agent_buffer_bytes`) shown on the panel's
    sensor screen (Section 16).
  - One code path in the agent for "broker unreachable" and "broker full" (FR-02, Section 21).
  - Peak load inside the design target is absorbed by the queue alone (see Open points for the
    arithmetic), so the agent buffer is only the second line.
- Negative / accepted trade-off:
  - **Loss of low-value events when an agent buffer fills up.** If the overload lasts long
    enough to fill an agent's `SENSOR_BUFFER_MAX_MB`, that sensor's `connection` and `http_probe`
    events are dropped first (behaviour score 10, Section 13.3), then the oldest events of any
    type. Every drop is counted per type and alerted, but the events are lost. Section 27.4 records this trade-off: "risk of
    event loss under overload (if the agent buffer fills up)".
  - **Two-stage loss point.** Events can wait in two places, the queue and the agent buffer, and
    loss is possible only in the second. Measuring "zero loss" (QS-12) therefore means checking
    both: the `events` table count and the agents' dropped-event counts.
  - **Disk use on every sensor agent.** Each agent needs up to `SENSOR_BUFFER_MAX_MB` of local
    disk at `SENSOR_BUFFER_PATH` (Section 17.1).
  - **Delay, not loss, under moderate overload.** Buffered events reach the engine late, so
    detection→block time (NFR-01, QS-01) is not met for them; this is accepted in favour of not
    losing them.
  - **Every publisher to `raw-events` must handle a negative confirm.** A publisher that does not
    use confirms or ignores a rejection loses the message without noticing. This applies to any
    tool that publishes directly to the queue, such as `attack-sim/load_gen.py` (Section 23; see
    Open points).
  - **T-08 remains Medium.** The limit protects the broker, not the sensors: a flood that fills
    every agent buffer still causes loss, lowest-scoring events first (Section 19).
- Affected quality attributes: capacity (+, the queue absorbs the QS-12 peak; −, bounded total
  storage), availability (+, a flood on `raw-events` does not stop the other publishers),
  security (+, T-08 bounded at the broker), observability (+, overload visible per sensor),
  performance (−, buffered events are delayed), resource use (−, disk on each sensor agent).
- Dissenting view: none recorded. No decision meeting was held; the owner proposed the ADR in
  writing and the team lead answered the open questions in the review of #120 (2026-10-31).
  The policy-instead-of-queue-argument point was raised by the owner in the same review.
- Condition for revisiting the decision: QS-12 shows that the limits are exceeded (event loss,
  agent buffers filling up, or queue depth not returning to zero) at the target load; or the
  broker moves from a single instance to a cluster (Section 18.5), which changes where the queue's
  storage lives and what an overflow costs.

## Open points
- **Final values.** `RAW_EVENTS_MAX_LENGTH = 100000` and `SENSOR_BUFFER_MAX_MB = 100` are the
  current defaults (Section 17.1, `.env.example`). Both are finalized after QS-12 (load test,
  week 11, Section 29) and recorded in Section 36 and Section 17.1.
- **Peak arithmetic.** The QS-12 peak is 1000 events/s × 60 s = 60,000 events, which is below
  100,000 even if the engine consumed nothing during the peak; the engine does consume, so the
  real queue depth should stay lower. At ~1 KB per event (Section 23) a 100 MB agent buffer holds
  roughly 100,000 events per sensor. Neither number has been measured yet.
- **`load_gen.py` bypasses the agent.** It publishes synthetic `RawEvent`s directly to the queue
  (Section 23), so the agent buffer is not in its path. It must use publisher confirms and handle
  a negative confirm itself (count it, retry or report it); otherwise a rejected publish during
  the load test would look like loss in the pipeline, or would go unnoticed. The script does not
  exist yet (`attack-sim/` has no `load_gen.py`).
- **Implementation follow-up (Role 1).** `shared/threatnet_shared/mq.py` still declares
  `x-max-length` and `x-overflow` as queue arguments (#109). It moves to the policy above, set by
  the broker bootstrap (`tools/lab_setup.py`), before the QS-12 load test.

## Decided questions
Answered by the team lead in the review of #120 (2026-10-31); the spec follows in #122.

1. **Buffer full with no `connection` events.** Drop by lowest score first: `connection` and
   `http_probe`, then the oldest event of any type. Every drop is counted per type. The agent
   never stops reading the honeypot log, because that would only hide the loss.
2. **Drain.** Retry with exponential backoff (the reconnect backoff), oldest event first,
   stopping at the first rejection. While the buffer is not empty, new events are appended to it
   instead of being published directly, so the order of Section 21 is kept.
3. **`actions` queue.** No overflow policy: its volume is small (one open item per IP,
   Section 13.4). On a negative confirm the engine nacks the raw event, which is redelivered
   (write first, then publish, ack last, Section 13.5).
4. **Quorum queues.** Quorum queues support `reject-publish` but not `reject-publish-dlx`, and
   the limit can be exceeded briefly because it is enforced with a small lag. To be proven by an
   integration test in #45 that fills a small `raw-events` queue and asserts the negative confirm
   (CI has a real RabbitMQ).
5. **Alert on a rejected publish.** No: it would flood the panel. The alert is on **loss**, when
   an agent drops a buffered event, counted by `threatnet_agent_dropped_events_total`
   (Sections 22.4, 22.5).
