// The PR flow from CONTRIBUTING.md: gates, the labels that report them, and
// takeovers. It runs from the default branch with a token that can write, so
// it reads the pull request only through the API and never runs its code.

const STATUS_CONTEXT = "pr-gates";
const GATES_MARKER = "<!-- pr-gates -->";
const BOT_LOGIN = "github-actions[bot]";
const MAX_TITLE = 72;
const TITLE = /^(build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test)(\([a-z0-9][a-z0-9-]*\))?!?: (.+)$/;
const SECTIONS = ["Problem", "Change", "Verification"];
// Address classes, host parsing and policy decisions: CONTRIBUTING.md asks
// for conformance vectors whenever these change.
const VECTOR_SOURCES = ["src/ip.rs", "src/host.rs", "src/policy.rs", "src/lists.rs", "src/punycode.rs"];

const LABELS = {
  gateFailed: { name: "pr:gate-failed", color: "d93f0b", description: "A PR gate failed; the pr-gates comment lists which." },
  doNotMerge: { name: "do-not-merge", color: "b60205", description: "Fails the PR gates until it is removed." },
  noChangelog: { name: "no-changelog", color: "c5def5", description: "Waives the changelog gate: users will notice nothing." },
  noVectors: { name: "no-vectors", color: "c5def5", description: "Waives the conformance gate: no security decision changed." },
  takeover: { name: "takeover", color: "5319e7", description: "A maintainer will finish this PR on its branch." },
  takeoverInProgress: { name: "takeover:in-progress", color: "8a63d2", description: "A maintainer is pushing commits to this PR." },
  takeoverReady: { name: "takeover:ready", color: "0e8a16", description: "Takeover done; waits for a maintainer to land it." },
  takeoverBlocked: { name: "takeover:blocked", color: "e99695", description: "Takeover blocked; a comment says why." },
};

const code = (text) => `\`${text}\``;

function titleProblem(title) {
  const match = TITLE.exec(title);
  if (!match) {
    return "The title is not a Conventional Commit, such as `fix(host): refuse octal ipv4 literals`.";
  }
  const subject = match[3];
  if (/^[A-Z]/.test(subject)) return "The title's subject starts with a capital letter.";
  if (subject.endsWith(".")) return "The title ends with a period.";
  if (title.length > MAX_TITLE) {
    return `The title is ${title.length} characters; keep it to ${MAX_TITLE}.`;
  }
  return null;
}

// The text under a `## heading`, without HTML comments, so an untouched
// template section counts as empty.
function sectionText(body, heading) {
  const lines = (body ?? "").replace(/<!--[\s\S]*?-->/g, "").split(/\r?\n/);
  const text = [];
  let inside = false;
  for (const line of lines) {
    const match = /^##\s+(.*?)\s*$/.exec(line);
    if (match) {
      inside = match[1].toLowerCase() === heading.toLowerCase();
    } else if (inside) {
      text.push(line);
    }
  }
  return text.join("\n").trim();
}

function evaluateGates({ title, body, files, labels, bot }) {
  const has = (label) => labels.includes(label.name);
  const failures = [];
  const titleIssue = titleProblem(title);
  if (titleIssue) failures.push(titleIssue);
  // Dependabot and other apps write their own bodies.
  if (!bot) {
    for (const section of SECTIONS) {
      if (!sectionText(body, section)) failures.push(`The **${section}** section is empty.`);
    }
  }
  if (files.some((f) => f.startsWith("src/")) && !files.includes("CHANGELOG.md") && !has(LABELS.noChangelog)) {
    failures.push(
      `${code("src/")} changed but ${code("CHANGELOG.md")} did not. Add an entry under **Unreleased**, ` +
        `or a maintainer adds ${code(LABELS.noChangelog.name)} when users will notice nothing.`,
    );
  }
  const security = VECTOR_SOURCES.filter((f) => files.includes(f));
  if (security.length > 0 && !files.some((f) => f.startsWith("conformance/")) && !has(LABELS.noVectors)) {
    failures.push(
      `${security.map(code).join(", ")} changed but ${code("conformance/")} did not. Add vectors for the ` +
        `decision that changed, or a maintainer adds ${code(LABELS.noVectors.name)} when none did.`,
    );
  }
  if (has(LABELS.doNotMerge)) failures.push(`The PR is labelled ${code(LABELS.doNotMerge.name)}.`);
  return failures;
}

// A fork PR can be pushed to only when its author allows edits by maintainers.
function takeoverAction({ labels, fork, maintainerCanModify }) {
  if (!labels.includes(LABELS.takeover.name)) return null;
  return fork && !maintainerCanModify ? "blocked" : "start";
}

function gatesComment(failures, repoUrl) {
  if (failures.length === 0) return `${GATES_MARKER}\n**PR gates: all pass.**`;
  return [
    GATES_MARKER,
    `**PR gates: ${failures.length} failing**`,
    "",
    ...failures.map((failure) => `- ${failure}`),
    "",
    "This comment updates as the PR changes. " +
      `[CONTRIBUTING.md](${repoUrl}/blob/HEAD/CONTRIBUTING.md#how-a-pull-request-moves) explains each gate.`,
  ].join("\n");
}

const TAKEOVER_STARTED =
  "A maintainer is taking this PR over. They will push commits to this branch on top of yours and " +
  "explain each push in a comment here. Pull before you push again, and please don't force-push.";

const TAKEOVER_BLOCKED =
  "A maintainer wants to finish this PR on its branch but cannot push to it. Tick **Allow edits by " +
  "maintainers** in the PR's sidebar, and a maintainer will add the `takeover` label again.";

async function run({ github, context, core }) {
  const { owner, repo } = context.repo;
  const repoUrl = `${context.serverUrl}/${owner}/${repo}`;
  const issue = { owner, repo, issue_number: context.payload.pull_request.number };
  // The payload can predate a label an earlier run changed; read the PR fresh.
  const { data: pr } = await github.rest.pulls.get({ owner, repo, pull_number: issue.issue_number });
  if (pr.state !== "open") return;

  const existing = await github.paginate(github.rest.issues.listLabelsForRepo, { owner, repo, per_page: 100 });
  for (const label of Object.values(LABELS)) {
    if (!existing.some((l) => l.name === label.name)) {
      await github.rest.issues.createLabel({ owner, repo, ...label });
    }
  }

  const labels = pr.labels.map((l) => l.name);
  const addLabel = async (label) => {
    if (labels.includes(label.name)) return;
    await github.rest.issues.addLabels({ ...issue, labels: [label.name] });
    labels.push(label.name);
  };
  const removeLabel = async (label) => {
    if (!labels.includes(label.name)) return;
    await github.rest.issues.removeLabel({ ...issue, name: label.name });
    labels.splice(labels.indexOf(label.name), 1);
  };

  const fork = !pr.head.repo || pr.head.repo.full_name !== pr.base.repo.full_name;
  const takeover = takeoverAction({ labels, fork, maintainerCanModify: pr.maintainer_can_modify });
  if (takeover) {
    await removeLabel(LABELS.takeover);
    await removeLabel(LABELS.takeoverReady);
    if (takeover === "blocked") {
      await removeLabel(LABELS.takeoverInProgress);
      await addLabel(LABELS.takeoverBlocked);
      await github.rest.issues.createComment({ ...issue, body: TAKEOVER_BLOCKED });
    } else {
      await removeLabel(LABELS.takeoverBlocked);
      await addLabel(LABELS.takeoverInProgress);
      await github.rest.issues.createComment({ ...issue, body: TAKEOVER_STARTED });
    }
    core.info(`takeover: ${takeover}`);
  }

  const files = await github.paginate(github.rest.pulls.listFiles, {
    owner,
    repo,
    pull_number: issue.issue_number,
    per_page: 100,
  });
  const failures = evaluateGates({
    title: pr.title,
    body: pr.body,
    files: files.flatMap((f) => (f.previous_filename ? [f.filename, f.previous_filename] : [f.filename])),
    labels,
    bot: pr.user.type === "Bot",
  });
  core.info(failures.length ? `gates failing:\n${failures.join("\n")}` : "gates pass");

  await github.rest.repos.createCommitStatus({
    owner,
    repo,
    sha: pr.head.sha,
    context: STATUS_CONTEXT,
    state: failures.length ? "failure" : "success",
    description: failures.length ? `${failures.length} failing; see the pr-gates comment` : "All PR gates pass",
    target_url: `${repoUrl}/actions/runs/${context.runId}`,
  });
  await (failures.length ? addLabel(LABELS.gateFailed) : removeLabel(LABELS.gateFailed));

  // One comment, edited in place. A PR that has always passed gets none.
  const comments = await github.paginate(github.rest.issues.listComments, { ...issue, per_page: 100 });
  const previous = comments.find((c) => c.user?.login === BOT_LOGIN && c.body?.includes(GATES_MARKER));
  const body = gatesComment(failures, repoUrl);
  if (previous && previous.body !== body) {
    await github.rest.issues.updateComment({ owner, repo, comment_id: previous.id, body });
  } else if (!previous && failures.length) {
    await github.rest.issues.createComment({ ...issue, body });
  }

  // Auto-merge lands the PR once required checks pass, and pr-gates is not
  // one of them, so a failing gate turns it off.
  if (failures.length && pr.auto_merge) {
    await github.graphql(
      "mutation($id: ID!) { disablePullRequestAutoMerge(input: { pullRequestId: $id }) { clientMutationId } }",
      { id: pr.node_id },
    );
    await github.rest.issues.createComment({
      ...issue,
      body: "Turned auto-merge off because a PR gate fails. Fix it, then turn auto-merge on again.",
    });
  }
}

module.exports = { LABELS, evaluateGates, gatesComment, run, sectionText, takeoverAction, titleProblem };
