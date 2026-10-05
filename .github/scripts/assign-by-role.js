// Assigns issues to people by role (PROJECT_SPEC Section 33). Run by .github/workflows/auto-assign.yml.
//
// Where the role comes from (first match wins):
//   1. "**Owner:** Role N" line in the body   (cards seeded by tools/seed_github_project.py)
//   2. "Owning role" dropdown of the Feature issue form
//   3. role:N labels added by a human         (e.g. on Bug / ADR issues)
//   4. area:* labels via `area_roles` in roles.yml (only when they point to exactly one role)
//   The `team_label` (role:all) means every role.
//
// What it does:
//   - Keeps the role:N labels in sync with the resolved role (so the board can filter by role).
//   - Assigns the role owner(s) if the issue has nobody assigned. Existing assignees are never
//     touched, unless the workflow is started manually with "reassign".
//
// Pure functions are exported separately so they can be unit-tested without GitHub.

"use strict";

const ROLE_LABEL = /^role:([1-9])$/;
const OWNER_LINE = /\*\*Owner:\*\*\s*Role\s*([1-9])\b/i;
const FORM_SECTION = /###\s*Owning role[^\n]*\n+\s*Role\s*([1-9])\b/i;

function labelNames(issue) {
  return (issue.labels || []).map((l) => (typeof l === "string" ? l : l.name));
}

function allRoles(config) {
  return Object.keys(config.roles).map(Number).sort();
}

/** @returns {{roles: number[], source: string}} */
function resolveRoles(issue, config) {
  const labels = labelNames(issue);
  const body = issue.body || "";

  if (config.team_label && labels.includes(config.team_label)) {
    return { roles: allRoles(config), source: "team label" };
  }
  const owner = body.match(OWNER_LINE);
  if (owner) return { roles: [Number(owner[1])], source: "Owner line" };

  const form = body.match(FORM_SECTION);
  if (form) return { roles: [Number(form[1])], source: "issue form" };

  const fromLabels = [
    ...new Set(labels.map((l) => l.match(ROLE_LABEL)).filter(Boolean).map((m) => Number(m[1]))),
  ].sort();
  if (fromLabels.length) return { roles: fromLabels, source: "role label" };

  const fromAreas = [
    ...new Set(labels.map((l) => (config.area_roles || {})[l]).filter((r) => r !== undefined)),
  ];
  if (fromAreas.length === 1) return { roles: [Number(fromAreas[0])], source: "area label" };

  return { roles: [], source: fromAreas.length > 1 ? "ambiguous area labels" : "none" };
}

function peopleFor(roles, config) {
  const people = [];
  const missing = [];
  for (const r of roles) {
    const role = config.roles[r] || config.roles[String(r)];
    if (!role || !role.owner) {
      missing.push(r);
      continue;
    }
    people.push(role.owner);
    if (config.assign_backup && role.backup) people.push(role.backup);
  }
  return { people: [...new Set(people)], missing };
}

/** Decide what to change on one issue. No side effects. */
function plan(issue, config, { reassign = false } = {}) {
  const { roles, source } = resolveRoles(issue, config);
  const labels = labelNames(issue);
  const current = (issue.assignees || []).map((a) => a.login);

  const wantLabels = roles.map((r) => `role:${r}`);
  const addLabels = wantLabels.filter((l) => !labels.includes(l));
  // Stale role labels are removed only when the role comes from the body/form, so that a
  // label a human set on purpose is never fought over.
  const removeLabels =
    source === "Owner line" || source === "issue form" || source === "area label"
      ? labels.filter((l) => ROLE_LABEL.test(l) && !wantLabels.includes(l))
      : [];

  const { people, missing } = peopleFor(roles, config);
  let addAssignees = [];
  let removeAssignees = [];
  if (people.length && (current.length === 0 || reassign)) {
    addAssignees = people.filter((p) => !current.includes(p));
    removeAssignees = reassign ? current.filter((p) => !people.includes(p)) : [];
  }

  return { roles, source, addLabels, removeLabels, addAssignees, removeAssignees, missing };
}

function isNoop(p) {
  return !(
    p.addLabels.length ||
    p.removeLabels.length ||
    p.addAssignees.length ||
    p.removeAssignees.length
  );
}

const LABEL_COLORS = { 1: "5319e7", 2: "0e8a16", 3: "fbca04", 4: "0052cc", 5: "d93f0b" };

async function ensureRoleLabels(github, repo, config, core) {
  const names = [...allRoles(config).map((r) => `role:${r}`)];
  if (config.team_label) names.push(config.team_label);
  for (const name of names) {
    try {
      await github.rest.issues.getLabel({ ...repo, name });
    } catch (e) {
      if (e.status !== 404) throw e;
      const r = name.match(ROLE_LABEL);
      await github.rest.issues.createLabel({
        ...repo,
        name,
        color: r ? LABEL_COLORS[r[1]] || "ededed" : "ededed",
        description: r ? `Owned by ${config.roles[r[1]].name}` : "Whole team",
      });
      core.info(`created label ${name}`);
    }
  }
}

async function apply(github, repo, issue, p, core, dryRun) {
  const n = issue.number;
  const say = (msg) => core.info(`#${n} ${dryRun ? "[dry-run] " : ""}${msg}`);
  if (p.addLabels.length) {
    say(`+labels ${p.addLabels.join(", ")}`);
    if (!dryRun) await github.rest.issues.addLabels({ ...repo, issue_number: n, labels: p.addLabels });
  }
  for (const name of p.removeLabels) {
    say(`-label ${name}`);
    if (!dryRun) await github.rest.issues.removeLabel({ ...repo, issue_number: n, name });
  }
  if (p.removeAssignees.length) {
    say(`-assignees ${p.removeAssignees.join(", ")}`);
    if (!dryRun)
      await github.rest.issues.removeAssignees({ ...repo, issue_number: n, assignees: p.removeAssignees });
  }
  if (p.addAssignees.length) {
    say(`+assignees ${p.addAssignees.join(", ")}`);
    if (!dryRun) {
      const res = await github.rest.issues.addAssignees({
        ...repo,
        issue_number: n,
        assignees: p.addAssignees,
      });
      const got = (res.data.assignees || []).map((a) => a.login);
      const ignored = p.addAssignees.filter((u) => !got.includes(u));
      if (ignored.length)
        core.warning(`#${n}: GitHub ignored ${ignored.join(", ")} (not a collaborator?)`);
    }
  }
}

/** Entry point for actions/github-script. */
async function run({ github, context, core, config, reassign = false, dryRun = false }) {
  const repo = { owner: context.repo.owner, repo: context.repo.repo };
  if (!dryRun) await ensureRoleLabels(github, repo, config, core);

  let issues;
  if (context.eventName === "issues") {
    issues = [context.payload.issue];
  } else {
    issues = (
      await github.paginate(github.rest.issues.listForRepo, { ...repo, state: "open", per_page: 100 })
    ).filter((i) => !i.pull_request);
  }

  const rows = [];
  const warned = new Set();
  for (const issue of issues) {
    if (issue.pull_request) continue;
    const p = plan(issue, config, { reassign });
    for (const r of p.missing) {
      if (!warned.has(r)) core.warning(`Role ${r} has no owner in .github/roles.yml`);
      warned.add(r);
    }
    if (!p.roles.length) core.notice(`#${issue.number}: no role found (${p.source}) - left alone`);
    if (!isNoop(p)) await apply(github, repo, issue, p, core, dryRun);
    rows.push([
      `#${issue.number}`,
      issue.title.slice(0, 60),
      p.roles.join(", ") || "-",
      p.source,
      p.addAssignees.join(", ") || (isNoop(p) ? "unchanged" : "-"),
    ]);
  }

  await core.summary
    .addHeading(`Auto-assign ${dryRun ? "(dry run)" : ""}`, 3)
    .addTable([
      [
        { data: "Issue", header: true },
        { data: "Title", header: true },
        { data: "Role", header: true },
        { data: "Source", header: true },
        { data: "Assigned", header: true },
      ],
      ...rows,
    ])
    .write();
}

module.exports = { run, plan, resolveRoles, peopleFor, isNoop };
