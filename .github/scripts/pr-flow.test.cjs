const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const flow = require("./pr-flow.cjs");

const TEMPLATE = fs.readFileSync(path.join(__dirname, "..", "pull_request_template.md"), "utf8");
const FILLED = TEMPLATE.replace("## Problem\n", "## Problem\n\nThe dialer panics on a name.\n")
  .replace("## Change\n", "## Change\n\nEnable tokio's rt feature.\n")
  .replace("## Verification\n", "## Verification\n\nA new test failed before and passes now.\n");
const pass = { title: "fix(dial): enable tokio rt", body: FILLED, files: [], labels: [], bot: false };

test("every title this repository has merged passes", () => {
  for (const title of [
    "chore: release 0.2.3",
    "feat(dial): add a tokio tcp dialer for non-http protocols",
    "docs(roadmap): list each shipped item under the release it shipped in",
    "docs: adopt the Contributor Covenant code of conduct",
    "ci: test releases without publish rights and pin actions by commit",
    "feat: load policies and operator lists with optional serde support",
    "chore(deps): bump dtolnay/rust-toolchain from 1.70.0 to 1.120.0",
    "feat!: drop reqwest 0.12",
  ]) {
    assert.equal(flow.titleProblem(title), null, title);
  }
});

test("titles that are not lowercase conventional commits fail", () => {
  for (const title of [
    "Add an optional Tokio TCP dialer for non-HTTP protocols",
    "feature: add a dialer",
    "feat(Dial): add a dialer",
    "feat: Add a dialer",
    "feat: add a dialer.",
    "feat:add a dialer",
    `feat: ${"a".repeat(70)}`,
  ]) {
    assert.notEqual(flow.titleProblem(title), null, title);
  }
});

test("an untouched template leaves every section empty", () => {
  const failures = flow.evaluateGates({ ...pass, body: TEMPLATE });
  assert.deepEqual(failures, [
    "The **Problem** section is empty.",
    "The **Change** section is empty.",
    "The **Verification** section is empty.",
  ]);
  assert.equal(flow.evaluateGates({ ...pass, body: null }).length, 3);
  assert.deepEqual(flow.evaluateGates(pass), []);
});

test("apps write their own bodies", () => {
  assert.deepEqual(flow.evaluateGates({ ...pass, body: "Bumps tokio.", bot: true }), []);
});

test("a source change needs a changelog entry or the waiver", () => {
  const files = ["src/dial.rs"];
  assert.equal(flow.evaluateGates({ ...pass, files }).length, 1);
  assert.deepEqual(flow.evaluateGates({ ...pass, files: [...files, "CHANGELOG.md"] }), []);
  assert.deepEqual(flow.evaluateGates({ ...pass, files, labels: ["no-changelog"] }), []);
  assert.deepEqual(flow.evaluateGates({ ...pass, files: ["tests/dial.rs", "README.md"] }), []);
});

test("a security decision needs conformance vectors or the waiver", () => {
  const files = ["src/host.rs", "src/policy.rs", "CHANGELOG.md"];
  const [failure] = flow.evaluateGates({ ...pass, files });
  assert.match(failure, /`src\/host.rs`, `src\/policy.rs` changed but `conformance\/` did not/);
  assert.deepEqual(flow.evaluateGates({ ...pass, files: [...files, "conformance/urls.tsv"] }), []);
  assert.deepEqual(flow.evaluateGates({ ...pass, files, labels: ["no-vectors"] }), []);
  // run() passes both paths of a rename, so moving a source still counts.
  assert.equal(flow.evaluateGates({ ...pass, files: ["src/address.rs", "src/ip.rs", "CHANGELOG.md"] }).length, 1);
});

test("do-not-merge fails the gates", () => {
  assert.deepEqual(flow.evaluateGates({ ...pass, labels: ["do-not-merge"] }), [
    "The PR is labelled `do-not-merge`.",
  ]);
});

test("a takeover of a fork needs edits by maintainers", () => {
  assert.equal(flow.takeoverAction({ labels: [], fork: true, maintainerCanModify: false }), null);
  assert.equal(flow.takeoverAction({ labels: ["takeover"], fork: true, maintainerCanModify: true }), "start");
  assert.equal(flow.takeoverAction({ labels: ["takeover"], fork: true, maintainerCanModify: false }), "blocked");
  assert.equal(flow.takeoverAction({ labels: ["takeover"], fork: false, maintainerCanModify: false }), "start");
});

test("the template's sections are the ones the gates read", () => {
  for (const heading of ["## Problem", "## Change", "## Verification"]) {
    assert.ok(TEMPLATE.includes(`\n${heading}\n`), heading);
  }
});

// A stand-in for the octokit client github-script passes in, recording writes.
function fakeGithub({ pr, files = [], comments = [], repoLabels = [] }) {
  const writes = [];
  const record = (name) => async (params) => {
    writes.push([name, params]);
    return { data: {} };
  };
  const lists = new Map();
  const github = {
    rest: {
      pulls: { get: async () => ({ data: pr }), listFiles: Symbol("listFiles") },
      issues: {
        listLabelsForRepo: Symbol("listLabelsForRepo"),
        listComments: Symbol("listComments"),
        createLabel: record("createLabel"),
        addLabels: record("addLabels"),
        removeLabel: record("removeLabel"),
        createComment: record("createComment"),
        updateComment: record("updateComment"),
      },
      repos: { createCommitStatus: record("createCommitStatus") },
    },
    paginate: async (method) => lists.get(method),
    graphql: async (query, variables) => writes.push(["graphql", { query, variables }]),
  };
  lists.set(
    github.rest.pulls.listFiles,
    files.map((file) => (typeof file === "string" ? { filename: file } : file)),
  );
  lists.set(github.rest.issues.listComments, comments);
  lists.set(
    github.rest.issues.listLabelsForRepo,
    repoLabels.map((name) => ({ name })),
  );
  return { github, writes };
}

const context = {
  repo: { owner: "o", repo: "r" },
  payload: { pull_request: { number: 7 } },
  serverUrl: "https://github.com",
  runId: 99,
};
const core = { info() {} };
const allLabels = Object.values(flow.LABELS).map((l) => l.name);
const openPr = (overrides) => ({
  state: "open",
  title: pass.title,
  body: FILLED,
  labels: [],
  head: { sha: "abc", repo: { full_name: "friend/r" } },
  base: { repo: { full_name: "o/r" } },
  maintainer_can_modify: true,
  user: { type: "User" },
  auto_merge: null,
  node_id: "PR_7",
  ...overrides,
});
const named = (writes, name) => writes.filter(([n]) => n === name).map(([, params]) => params);

test("the first run creates the managed labels", async () => {
  const { github, writes } = fakeGithub({ pr: openPr(), repoLabels: ["bug", "takeover"] });
  await flow.run({ github, context, core });
  assert.deepEqual(
    named(writes, "createLabel").map((l) => l.name),
    allLabels.filter((name) => name !== "takeover"),
  );
});

test("takeover starts on a fork that allows edits", async () => {
  const pr = openPr({ labels: [{ name: "takeover" }, { name: "takeover:blocked" }] });
  const { github, writes } = fakeGithub({ pr, repoLabels: allLabels });
  await flow.run({ github, context, core });
  assert.deepEqual(named(writes, "removeLabel").map((p) => p.name), ["takeover", "takeover:blocked"]);
  assert.deepEqual(named(writes, "addLabels").map((p) => p.labels), [["takeover:in-progress"]]);
  assert.match(named(writes, "createComment")[0].body, /taking this PR over/);
});

test("takeover is blocked on a fork that does not allow edits", async () => {
  const pr = openPr({ labels: [{ name: "takeover" }], maintainer_can_modify: false });
  const { github, writes } = fakeGithub({ pr, repoLabels: allLabels });
  await flow.run({ github, context, core });
  assert.deepEqual(named(writes, "addLabels").map((p) => p.labels), [["takeover:blocked"]]);
  assert.match(named(writes, "createComment")[0].body, /Allow edits by maintainers/);
});

test("failing gates report once and turn auto-merge off", async () => {
  const pr = openPr({ title: "Add a dialer", auto_merge: { merge_method: "squash" } });
  const { github, writes } = fakeGithub({ pr, files: ["src/dial.rs"], repoLabels: allLabels });
  await flow.run({ github, context, core });
  const [status] = named(writes, "createCommitStatus");
  assert.equal(status.state, "failure");
  assert.equal(status.sha, "abc");
  assert.equal(status.context, "pr-gates");
  assert.deepEqual(named(writes, "addLabels").map((p) => p.labels), [["pr:gate-failed"]]);
  const [gates, autoMerge] = named(writes, "createComment");
  assert.match(gates.body, /^<!-- pr-gates -->\n\*\*PR gates: 2 failing\*\*/);
  assert.match(gates.body, /https:\/\/github\.com\/o\/r\/blob\/HEAD\/CONTRIBUTING\.md#how-a-pull-request-moves/);
  assert.match(autoMerge.body, /Turned auto-merge off/);
  assert.deepEqual(named(writes, "graphql")[0].variables, { id: "PR_7" });
});

test("a renamed security source still needs vectors", async () => {
  const files = [{ filename: "src/address.rs", previous_filename: "src/ip.rs" }, "CHANGELOG.md"];
  const { github, writes } = fakeGithub({ pr: openPr(), files, repoLabels: allLabels });
  await flow.run({ github, context, core });
  assert.match(named(writes, "createComment")[0].body, /`src\/ip.rs` changed but `conformance\/` did not/);
});

test("fixed gates edit the earlier comment and clear the label", async () => {
  const pr = openPr({ labels: [{ name: "pr:gate-failed" }] });
  const comments = [
    { id: 1, user: { login: "friend" }, body: "<!-- pr-gates --> quoted" },
    { id: 2, user: { login: "github-actions[bot]" }, body: "<!-- pr-gates -->\n**PR gates: 1 failing**" },
  ];
  const { github, writes } = fakeGithub({ pr, comments, repoLabels: allLabels });
  await flow.run({ github, context, core });
  assert.equal(named(writes, "createCommitStatus")[0].state, "success");
  assert.deepEqual(named(writes, "removeLabel").map((p) => p.name), ["pr:gate-failed"]);
  assert.deepEqual(named(writes, "updateComment"), [
    { owner: "o", repo: "r", comment_id: 2, body: "<!-- pr-gates -->\n**PR gates: all pass.**" },
  ]);
  assert.deepEqual(named(writes, "createComment"), []);
});

test("a passing PR gets no comment and a closed one is left alone", async () => {
  let { github, writes } = fakeGithub({ pr: openPr(), repoLabels: allLabels });
  await flow.run({ github, context, core });
  assert.deepEqual(named(writes, "createComment"), []);
  ({ github, writes } = fakeGithub({ pr: openPr({ state: "closed" }), repoLabels: allLabels }));
  await flow.run({ github, context, core });
  assert.deepEqual(writes, []);
});
