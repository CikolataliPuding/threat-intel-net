// Weekly status report for the Monday sync (TEAM_LEAD_GUIDE Section 3). Run by
// .github/workflows/weekly-status.yml.
//
// Posts one comment per week on a single open issue labelled `status-report` (created on the
// first run), so the report history stays in one place and does not flood the issue list.
//
// Pure functions are exported separately so they can be unit-tested without GitHub.

"use strict";

const REPORT_LABEL = "status-report";
const REPORT_TITLE = "Weekly status";
const DAY_MS = 24 * 60 * 60 * 1000;

const days = (from, to) => Math.floor((to - from) / DAY_MS);
const fmtDate = (d) => d.toISOString().slice(0, 10);
const ref = (i) => `#${i.number} ${i.title}`;

/** The milestone the team is in now: the open one with the nearest due date that has not passed. */
function currentMilestone(milestones, now) {
  const dated = milestones
    .filter((m) => m.due_on)
    .sort((a, b) => new Date(a.due_on) - new Date(b.due_on));
  return dated.find((m) => new Date(m.due_on) >= now) || dated[dated.length - 1] || null;
}

function groupByAssignee(issues) {
  const groups = new Map();
  for (const i of issues) {
    const who = (i.assignees || []).map((a) => a.login);
    for (const login of who.length ? who : ["(unassigned)"]) {
      if (!groups.has(login)) groups.set(login, []);
      groups.get(login).push(i);
    }
  }
  return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
}

/**
 * Build the report body.
 * @param {{now: Date, milestones: object[], issues: object[], pulls: object[]}} input
 *   milestones: open milestones; issues: open issues (no PRs); pulls: open pull requests.
 */
function buildReport({ now, milestones, issues, pulls }) {
  const lines = [`## Week of ${fmtDate(now)}`, ""];
  const current = currentMilestone(milestones, now);

  if (current) {
    const due = new Date(current.due_on);
    const left = days(now, due);
    const inCurrent = issues.filter((i) => i.milestone && i.milestone.number === current.number);
    const done = current.closed_issues;
    const total = done + current.open_issues;
    lines.push(
      `### ${current.title}`,
      `Due ${fmtDate(due)} (${left >= 0 ? `${left} days left` : `${-left} days overdue`}) · ` +
        `${done}/${total} closed`,
      "",
    );
    if (inCurrent.length) {
      for (const [who, list] of groupByAssignee(inCurrent)) {
        lines.push(`**${who === "(unassigned)" ? who : `@${who}`}**`);
        for (const i of list) lines.push(`- [ ] ${ref(i)}`);
        lines.push("");
      }
    } else {
      lines.push("Nothing open in this milestone.", "");
    }
  } else {
    lines.push("No open milestone with a due date.", "");
  }

  const overdue = issues.filter(
    (i) =>
      i.milestone &&
      i.milestone.due_on &&
      new Date(i.milestone.due_on) < now &&
      (!current || i.milestone.number !== current.number),
  );
  if (overdue.length) {
    lines.push(`### Overdue (${overdue.length})`);
    for (const i of overdue) {
      const who = (i.assignees || []).map((a) => `@${a.login}`).join(", ") || "unassigned";
      lines.push(`- ${ref(i)} · ${i.milestone.title} · ${who}`);
    }
    lines.push("");
  }

  const open = pulls.filter((p) => !p.draft);
  if (open.length) {
    lines.push(`### Pull requests waiting (${open.length})`);
    for (const p of open) {
      const age = days(new Date(p.created_at), now);
      const reviewers = (p.requested_reviewers || []).map((r) => `@${r.login}`).join(", ");
      lines.push(
        `- #${p.number} ${p.title} · by @${p.user.login} · open ${age} d` +
          (reviewers ? ` · review requested: ${reviewers}` : ""),
      );
    }
    lines.push("");
  }

  const unassigned = issues.filter(
    (i) => !(i.assignees || []).length && !(i.labels || []).some((l) => l.name === REPORT_LABEL),
  );
  if (unassigned.length) {
    lines.push(`### Without an owner (${unassigned.length})`);
    for (const i of unassigned) lines.push(`- ${ref(i)}`);
    lines.push("");
  }

  lines.push("<sub>Posted by `.github/workflows/weekly-status.yml`.</sub>");
  return lines.join("\n");
}

async function findOrCreateReportIssue(github, repo, core) {
  const found = await github.rest.issues.listForRepo({
    ...repo,
    state: "open",
    labels: REPORT_LABEL,
    per_page: 1,
  });
  if (found.data.length) return found.data[0].number;
  try {
    await github.rest.issues.getLabel({ ...repo, name: REPORT_LABEL });
  } catch (e) {
    if (e.status !== 404) throw e;
    await github.rest.issues.createLabel({
      ...repo,
      name: REPORT_LABEL,
      color: "c5def5",
      description: "Weekly status report (one issue, one comment per week)",
    });
  }
  const created = await github.rest.issues.create({
    ...repo,
    title: REPORT_TITLE,
    labels: [REPORT_LABEL],
    body: "One comment per week with the status of the current milestone. Read it before the Monday sync.",
  });
  core.info(`created report issue #${created.data.number}`);
  return created.data.number;
}

/** Entry point for actions/github-script. */
async function run({ github, context, core, dryRun = false, now = new Date() }) {
  const repo = { owner: context.repo.owner, repo: context.repo.repo };
  const [milestones, items, pulls] = await Promise.all([
    github.paginate(github.rest.issues.listMilestones, { ...repo, state: "open", per_page: 100 }),
    github.paginate(github.rest.issues.listForRepo, { ...repo, state: "open", per_page: 100 }),
    github.paginate(github.rest.pulls.list, { ...repo, state: "open", per_page: 100 }),
  ]);
  const issues = items.filter((i) => !i.pull_request);
  const body = buildReport({ now, milestones, issues, pulls });

  await core.summary.addRaw(body).write();
  if (dryRun) {
    core.info("dry run: report written to the job summary only");
    return;
  }
  const number = await findOrCreateReportIssue(github, repo, core);
  await github.rest.issues.createComment({ ...repo, issue_number: number, body });
  core.info(`report posted on #${number}`);
}

module.exports = { run, buildReport, currentMilestone, groupByAssignee };
