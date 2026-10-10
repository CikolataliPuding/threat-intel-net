# Team Lead Guide — Distributed and Autonomous Threat Intelligence Network

> This document is for you. The other documents describe the project; this one describes **what you do**.
> Related documents: `PROJECT_PLAN.md` (scope and schedule), `PROJECT_SPEC.md` (technical design, Section 33 team roles).

---

## 1. What Your Job Is — and Isn't

**Your job:**
- Protect the **integrity** of the project: do the parts fit together, is the scope drifting?
- Make sure decisions are **recorded** (ADRs). A large part of the course grade is here.
- Spot blockers early and clear them.
- Make sure everyone can **explain their own area** at the defense.
- Own the shared contracts (`shared/` schemas, `policy.yaml`).

**Not your job:**
- Writing most of the code yourself. This is the most common team-lead mistake: because you are fast you take on the work, your teammates don't learn the project, they go silent when questioned at the defense, and the grade drops.
- Making every decision alone. The owner makes the technical decision; you check consistency.
- Thinking for everyone. Instead of solving the problem, ask the question: "Why did you do it this way, what was the alternative?"

**Your own code area** (Section 33, Role 1): engine skeleton, scoring, decision engine, `shared/` schemas, configuration loading. Your share of the total effort should not be larger than anyone else's.

### Your deliverables as Role 1 (PROJECT_SPEC Section 33)

| Type | Item | Due |
|---|---|---|
| ADR | ADR-001 (draft exists), ADR-004, ADR-010, ADR-011 | End of week 4 |
| ADR | ADR-008, ADR-017, ADR-018 (draft exists) | End of week 5 |
| Document | Stakeholders and concerns (Section 3), numbered requirements (Section 4) | End of week 2 |
| Document | Traceability matrix (Section 28) — keep current on every PR | Continuous |
| Document | ATAM analysis (Section 27) | Week 11 |
| Diagram | C4 levels 1–2 | Week 4 |
| Diagram | Class, activity and indicator state diagrams | Week 5 |
| Code | Engine skeleton, `config/` hot reload, scoring, decision, `shared/` schemas | Week 5 (scoring frozen), week 9 (done) |

### One-time repository setup

- [ ] Replace `@team-lead` in `.github/CODEOWNERS` with your GitHub username.
- [ ] Protect the `main` branch: PR required, at least 1 approval, "Require review from Code Owners", no merge without green CI.
- [ ] Everyone runs `make install && make lint && make test` and posts in the channel that it is green.

---

## 2. First Week: Concrete Steps

| Order | Task | Time |
|---|---|---|
| 1 | Read the scope document and the specification end to end with the team (in a meeting, out loud) | 90 min |
| 2 | Assign roles; everyone states their preference, you resolve conflicts | 20 min |
| 3 | Close the 12 open decisions in `PROJECT_SPEC.md` Section 36; put a date on those that stay open | 45 min |
| 4 | Set up the repository: skeleton folders, `shared/schemas.py`, `Makefile`, CI, `AGENTS.md` | You, 1 day |
| 5 | Everyone gets a "hello world" running in their own area (honeypot starts, empty panel opens) | Weekend |
| 6 | Set up a communication channel + task board (GitHub Projects or Trello), split all work into cards | 1 hour |
| 7 | Get a 15-minute confirmation meeting with the instructor: are scope and deliverable expectations right? | — |

**Do item 4 yourself.** If the shared schemas and skeleton are not ready in the first days, everyone invents their own format and two weeks later you face a merge nightmare.

---

## 3. Meeting Rhythm

| What | How often | Duration | Content |
|---|---|---|---|
| Short sync | Twice a week (e.g. Mon/Thu) | 15 min | Everyone: what I did, what I'll do, where I'm blocked |
| Weekly progress | Once a week | 45–60 min | Demo (show something that runs), status against plan, risks |
| Decision meeting | As needed | 30 min | Only topics that require an ADR |
| Integration day | Every 2 weeks | 2–3 hours | Do everyone's parts work together? |

**Rules:**
- A 15-minute meeting lasts 15 minutes. If it goes into detail, say "you two, discuss this afterwards".
- Every meeting produces three things: decisions, who does what, by when. Post them in the channel.
- Nobody comes unprepared: if there is no answer to "what did I do", discuss why.

---

## 4. Decision Making and the ADR Process

1. **When a topic requires a decision** (two alternatives exist and the choice affects the architecture), open a card with the `adr/` label.
2. The decision owner (listed in the ADR list in Section 35) writes the draft: context, at least two alternatives, pros/cons.
3. It is discussed in a 30-minute meeting. **The discussion is about alternatives, not people.**
4. If there is no agreement, the decision is yours. But write down the rationale and put the opposing view in the ADR's "Consequences" as an "accepted trade-off". This keeps the peace in the team and helps you at the defense.
5. The decision goes into `docs/adr/` and is merged via PR.

**Golden rule:** Nothing should be left where the answer to "Why did we do it this way?" is "I don't know, it just happened". The whole course revolves around this question.

---

## 5. Code and Quality Control

- `CODEOWNERS` makes your approval mandatory on `shared/`, `policy/` and `docs/adr/`. You don't have to review other areas, but read one PR from each area every two weeks; see what the team writes and how.
- When reviewing, look at the **contract** first: does it follow the schema, the pattern, is configuration buried in code? Variable naming debates come last.
- Write your comments as questions: "An external call is made here without a circuit breaker — is that intentional?" This works better than "you did it wrong".
- Check `make test` and `make lint` output once a week. If CI is broken, nobody takes new work.

---

## 6. How to Treat Your Teammates

**Core attitude:** The team lead is not the person who knows the most but the one who **takes the most responsibility**. Your authority comes not from the title but from coming prepared and keeping your word.

- **Everyone has an area of ownership.** People care about work they own. "This is your area, you make the call, I'll back you" goes a long way.
- **Praise in public, criticize in private.** Never correct anyone in the group channel; write privately.
- **Give credit.** At the presentation, each part is presented by the person who built it. Telling the instructor "my teammate did this" doesn't lower your grade; it strengthens the team.
- **Ask for bad news early.** Say up front: "If it's not going to make it, tell me today and we'll solve it together; if you tell me in two days, we can't."  Hiding a blocker is the biggest risk.
- **Don't micromanage.** Talk about when it will be done and what it depends on, not how to do it.
- **Everyone learns at a different pace.** Not giving work to a teammate you see as weaker is the easy way out; give them a smaller but real piece and pair them with someone.

### Difficult situations and what to do

| Situation | Approach |
|---|---|
| Someone doesn't deliver | Ask privately first: blocked, didn't understand, no time? Don't look for a solution before knowing the cause. Then shrink the task and add an intermediate deadline. |
| It keeps happening | Talk to the person directly, not in front of the team: "This task is yours and if it's not delivered by X, this part won't make it." If it still doesn't work, split the task and inform the instructor **without exaggerating**. |
| Two people disagree on a technical topic | Timebox it (20 min). If unresolved, turn it into an ADR; the decision is yours. |
| Someone wants to do everything themselves | Give them the hardest part, but add the responsibility of "explain it to someone else". |
| The team doesn't come to meetings | Reduce the number of meetings but make the remaining ones sacred. Unproductive meetings breed absence. |
| "Let's also add this" ideas that grow the scope | Standard answer: "Good idea, I'm adding it to `docs/backlog.md`; we'll look at it once the core flow is done." Don't reject, defer. |

---

## 7. Managing a Team That Works With AI Agents

Everyone on this project will use AI agents. The risks are different:

- **Make everyone use `AGENTS.md`.** If agents don't read the shared rules, everyone's code comes out with different patterns.
- **Nobody merges code they don't understand.** Your PR rule: a PR whose author cannot answer "Why did you write this line this way?" does not get merged. The instructor will ask the same question at the defense.
- **Agent output is not an ADR.** The rationale must come from the team's own discussion; the agent only helps with writing.
- **Don't let agents loose on schema and policy files.** They go through your approval, otherwise everyone's agent will "improve" the schema.
- **Tests can be written with agents but must be reviewed.** Agents sometimes test their own assumption, not the code.

---

## 8. Your Weekly Checklist

Spend 10 minutes at the end of every week and ask:

- [ ] What working (demoable) thing was added this week?
- [ ] Which ADRs were written or updated this week?
- [ ] Is the traceability matrix (Section 28) current?
- [ ] Has anyone been stuck on the same task for two weeks?
- [ ] Where are we against the week's target in the plan; if we're behind, what do we cut?
- [ ] Has anything changed in the risk list?
- [ ] Which deliverable documents are still empty?

---

## 9. Your Focus by Schedule

| Week | Your main work | Watch out |
|---|---|---|
| 1–2 | Repository skeleton, schemas, roles, closing open decisions | Contracts must be ready before anyone writes code |
| 3–4 | Architecture design, first ADRs, C4 and component diagrams | Don't leave diagrams to the end; draw them while designing |
| 5 | Detailed design, remaining ADRs, scoring and decision engine | Freeze the scoring formula early, otherwise the panel and tests can't be written |
| 6–7 | Integration: sensor → queue → engine end to end | **These weeks are critical.** If the end-to-end flow doesn't work by the end of week 7, cut scope |
| 8–9 | Completing enrichment and the decision engine | Are the external API quota and mock data ready? |
| 10 | Panel, action agent, optional extensions | Optional work only if the core is done |
| 11 | Quality scenario measurements, ATAM, missing documents | Report measurements honestly; a scenario that misses its target is also a finding |
| 12 | Report, presentation, demo rehearsal | At least two full rehearsals; record a backup video |

**Cut decision (weeks 7 and 10):** If it clearly won't make it, cut in the order given in the project plan: `auth_log` sensor, metrics infrastructure (Prometheus), replay mode, second engine instance. The core flow (sensor → score → decision → block → panel) is never cut.

> The second engine instance is deliberately last: if it is cut, NFR-06 / QS-06 (uninterrupted evolution) and the 08:15 demo step cannot be met. In that case it is recorded as a finding in the ATAM risk list.

---

## 10. Preparing for the Defense

- Every member is ready for **three questions** about their area: What does this part do? Why was it designed this way? What was the alternative and why was it rejected?
- The questions for you are usually about the whole: why this architectural style, which quality attributes did you prioritize, what was your biggest trade-off, what would you do differently.
- Have a ready answer for **"What would you do differently?"** It shows maturity and is usually asked.
- If you are asked something you don't know, don't make it up: say "We didn't measure that; it could be measured this way." Honesty scores much better than a wrong answer.
- In the presentation: first 60 seconds the problem, next 2 minutes the architecture, the rest demo and trade-offs. Don't show lines of code.

---

## 11. Common Team-Lead Mistakes

1. Writes all the code alone; the team doesn't learn and falls apart at the defense.
2. Leaves documents to the last two weeks; ADRs are made up retroactively and it shows.
3. Leaves integration to the end; parts work individually but not together.
4. Grows the scope ("let's add ML too"); nothing gets finished.
5. Makes problems personal; resentment grows in the team.
6. Hides risks in the report. The instructor sees them anyway; a consciously reported limitation earns points, a hidden gap loses them.

---

## 12. Short Message Templates

> These are written in English for the repository; adapt them to the language your team actually uses.

**Weekly meeting call:**
> Tomorrow 19:00, 45 min. Everyone shows something working in their area (small is fine). If you're blocked on something, write it today so I can put it on the agenda.

**About a delay (privately):**
> Hi, part X was planned for this week — how's it going? If you're stuck on something let's look at it together, or we can shrink the task. Which would work better for you?

**To a scope-growing request:**
> Good idea, I've added it to the backlog. Let's not start on it before the core flow is done; if there's time in week 10, it's the first thing we'll do.

**Closing a decision:**
> We've heard both alternatives. We're going with X because <rationale>. I'm recording Y's advantage in the ADR as an "accepted trade-off". Any objections today, please — the ADR closes tomorrow.

---

## 13. One-Sentence Summary

A good team lead is not the best developer on the team, but the person who builds an environment where **everyone knows what everyone is doing, the reason for every decision is written down, and bad news is heard early**.
