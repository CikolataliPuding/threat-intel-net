// Run: node --test .github/scripts/
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { plan, resolveRoles } = require("./assign-by-role.js");

const config = {
  assign_backup: false,
  team_label: "role:all",
  roles: {
    1: { name: "Role 1", owner: "lead", backup: "b1" },
    2: { name: "Role 2", owner: "infra", backup: "" },
    3: { name: "Role 3", owner: "data", backup: "" },
    4: { name: "Role 4", owner: "", backup: "" }, // not filled in yet
  },
  area_roles: { "area:engine": 1, "area:sensors": 2, "area:data": 3, "area:panel": 4 },
};

const seeded = (role, extra = {}) => ({
  number: 1,
  title: "t",
  body: `**Spec:** §13 · **Owner:** Role ${role} · Infra & Sensors · **Target:** W6`,
  labels: [{ name: "type:feature" }],
  assignees: [],
  ...extra,
});

test("seeded card: role from Owner line, assigned and labelled", () => {
  const p = plan(seeded(2), config);
  assert.deepEqual(p.roles, [2]);
  assert.equal(p.source, "Owner line");
  assert.deepEqual(p.addAssignees, ["infra"]);
  assert.deepEqual(p.addLabels, ["role:2"]);
});

test("feature form dropdown", () => {
  const body = "### Spec reference\n\n§13.2\n\n### Owning role (Section 33)\n\nRole 3 · Enrichment/Data/Security\n\n### Scope\n\nx";
  assert.deepEqual(resolveRoles({ body, labels: [] }, config).roles, [3]);
});

test("existing assignee is kept unless reassign", () => {
  const issue = seeded(2, { assignees: [{ login: "someone" }] });
  assert.deepEqual(plan(issue, config).addAssignees, []);
  const r = plan(issue, config, { reassign: true });
  assert.deepEqual(r.addAssignees, ["infra"]);
  assert.deepEqual(r.removeAssignees, ["someone"]);
});

test("body changed from role 2 to 3: stale label removed", () => {
  const p = plan(seeded(3, { labels: [{ name: "role:2" }] }), config);
  assert.deepEqual(p.addLabels, ["role:3"]);
  assert.deepEqual(p.removeLabels, ["role:2"]);
});

test("bug issue with a manual role label", () => {
  const p = plan({ number: 2, title: "b", body: "crash", labels: [{ name: "role:1" }], assignees: [] }, config);
  assert.equal(p.source, "role label");
  assert.deepEqual(p.addAssignees, ["lead"]);
  assert.deepEqual(p.removeLabels, []);
});

test("area label fallback, but not when ambiguous", () => {
  const one = { body: "", labels: [{ name: "area:sensors" }, { name: "area:docs" }] };
  assert.deepEqual(resolveRoles(one, config).roles, [2]);
  const two = { body: "", labels: [{ name: "area:sensors" }, { name: "area:panel" }] };
  assert.deepEqual(resolveRoles(two, config).roles, []);
});

test("team label assigns every filled-in owner, reports missing ones", () => {
  const p = plan({ number: 3, title: "x", body: "**Owner:** Role 1", labels: [{ name: "role:all" }], assignees: [] }, config);
  assert.deepEqual(p.roles, [1, 2, 3, 4]);
  assert.deepEqual(p.addAssignees, ["lead", "infra", "data"]);
  assert.deepEqual(p.missing, [4]);
});

test("role without owner: labelled, not assigned", () => {
  const p = plan(seeded(4), config);
  assert.deepEqual(p.addLabels, ["role:4"]);
  assert.deepEqual(p.addAssignees, []);
  assert.deepEqual(p.missing, [4]);
});

test("backup assigned when enabled", () => {
  const p = plan(seeded(1), { ...config, assign_backup: true });
  assert.deepEqual(p.addAssignees, ["lead", "b1"]);
});

test("a stray 'Role 2' in free text is not a role", () => {
  const issue = { body: "Talk to Role 2 about the gateway", labels: [] };
  assert.deepEqual(resolveRoles(issue, config).roles, []);
});
