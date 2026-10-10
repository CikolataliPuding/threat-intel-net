// Run: node --test .github/scripts/weekly-status.test.js
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { buildReport, currentMilestone } = require("./weekly-status.js");

const now = new Date("2026-10-05T06:00:00Z");
const m1 = { number: 1, title: "M1 · W1-2", due_on: "2026-10-11T00:00:00Z", open_issues: 2, closed_issues: 1 };
const m2 = { number: 2, title: "M2 · W3-4", due_on: "2026-10-25T00:00:00Z", open_issues: 1, closed_issues: 0 };
const m0 = { number: 9, title: "M0 · old", due_on: "2026-09-27T00:00:00Z", open_issues: 1, closed_issues: 0 };

const issue = (number, title, milestone, assignees = [], labels = []) => ({
  number,
  title,
  milestone,
  assignees: assignees.map((login) => ({ login })),
  labels: labels.map((name) => ({ name })),
});

test("current milestone is the nearest one not yet due", () => {
  assert.equal(currentMilestone([m2, m0, m1], now).number, 1);
});

test("all milestones past due: falls back to the last one", () => {
  assert.equal(currentMilestone([m0], now).number, 9);
});

test("no dated milestone", () => {
  assert.equal(currentMilestone([{ number: 3, title: "x", due_on: null }], now), null);
});

test("report groups the current milestone by assignee and lists the rest", () => {
  const issues = [
    issue(4, "Schemas", m1, ["lead"]),
    issue(5, "Use cases", m1, ["ethem"]),
    issue(14, "ADR-001", m2, ["lead"]),
    issue(99, "Old thing", m0, []),
    issue(82, "Sonar", null, []),
    issue(100, "Weekly status", null, [], ["status-report"]),
  ];
  const pulls = [
    { number: 84, title: "docs(spec)", draft: false, user: { login: "lead" }, created_at: "2026-10-03T06:00:00Z", requested_reviewers: [{ login: "infra" }] },
    { number: 85, title: "wip", draft: true, user: { login: "x" }, created_at: "2026-10-04T06:00:00Z" },
  ];
  const r = buildReport({ now, milestones: [m1, m2, m0], issues, pulls });

  assert.match(r, /### M1 · W1-2\nDue 2026-10-11 \(5 days left\) · 1\/3 closed/);
  assert.match(r, /\*\*@ethem\*\*\n- \[ \] #5 Use cases/);
  assert.match(r, /\*\*@lead\*\*\n- \[ \] #4 Schemas/);
  assert.doesNotMatch(r, /#14 ADR-001/); // next milestone is not listed
  assert.match(r, /### Overdue \(1\)\n- #99 Old thing · M0 · old · unassigned/);
  assert.match(r, /#84 docs\(spec\) · by @lead · open 2 d · review requested: @infra/);
  assert.doesNotMatch(r, /#85/); // drafts are skipped
  assert.match(r, /### Without an owner \(2\)/);
  assert.doesNotMatch(r, /#100 Weekly status/); // the report issue itself is not "without an owner"
});
