import assert from "node:assert/strict";
import { test } from "node:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { AllowList, resolveApprovalProfile } from "./allowlist.ts";
import type { AllowEntry } from "./types.ts";

function makeList(entries: AllowEntry[]): { list: AllowList; dir: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-allow-"));
  const file = path.join(dir, "allow.json");
  fs.writeFileSync(file, JSON.stringify({ permanent: entries }), "utf-8");
  return { list: new AllowList(file), dir };
}

function cleanup(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}

const CWD = "/work/project";

test("exact permanent match still wins before pattern and domain", () => {
  const { list, dir } = makeList([
    { tool: "bash", key: "chmod 600 ~/.draft", cwd: CWD, timestamp: "2026-01-01" },
  ]);
  try {
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.draft", CWD), true);
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.other", CWD), false);
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.draft", "/other/cwd"), false);
  } finally {
    cleanup(dir);
  }
});

test("pattern entries match normalized commands by glob", () => {
  const { list, dir } = makeList([
    {
      tool: "bash",
      key: "chmod 600 ~/.draft",
      cwd: CWD,
      timestamp: "2026-01-01",
      pattern: "chmod * ~/.draft",
    },
    {
      tool: "bash",
      key: "git push -f origin feature",
      cwd: CWD,
      timestamp: "2026-01-01",
      pattern: "git push * origin feature",
    },
  ]);
  try {
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.draft", CWD), true);
    assert.equal(list.isAllowed("bash", "chmod 755 ~/.draft", CWD), true);
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.other", CWD), false);
    assert.equal(list.isAllowed("bash", "git push -f origin feature", CWD), true);
    assert.equal(list.isAllowed("bash", "git push -f origin main", CWD), false);
  } finally {
    cleanup(dir);
  }
});

test("domain entries require every path argument inside the domain", () => {
  const domain = "/home/jay/projects";
  const { list, dir } = makeList([
    {
      tool: "bash",
      key: "chmod 600 file",
      cwd: CWD,
      timestamp: "2026-01-01",
      domain,
    },
  ]);
  try {
    assert.equal(
      list.isAllowed("bash", "chmod 600 /home/jay/projects/app/secret.env", CWD),
      true,
    );
    assert.equal(
      list.isAllowed("bash", "chmod 600 /home/jay/projects/app/secret.env /home/jay/projects/b.txt", CWD),
      true,
    );
    // A path outside the domain defeats the scoped allow.
    assert.equal(
      list.isAllowed("bash", "chmod 600 /home/jay/projects/a /etc/passwd", CWD),
      false,
    );
    assert.equal(
      list.isAllowed("bash", "chmod 600 /var/log/app.log", CWD),
      false,
    );
    // No path-like argument: cwd must itself be inside the domain.
    assert.equal(list.isAllowed("bash", "npm run build", "/home/jay/projects/app"), true);
    assert.equal(list.isAllowed("bash", "npm run build", CWD), false);
  } finally {
    cleanup(dir);
  }
});

test("profile derivation honors explicit empty values and standard agent directories", () => {
  assert.equal(resolveApprovalProfile({ OMP_PROFILE: "", PI_PROFILE: "pi-other" }), "default");
  assert.equal(resolveApprovalProfile({ PI_PROFILE: "" }), "default");
  assert.equal(resolveApprovalProfile({ PI_PROFILE: "pi-named" }), "pi-named");
  assert.equal(resolveApprovalProfile({ ORCA_OMP_SOURCE_AGENT_DIR: "/home/u/.omp/agent" }), "default");
  assert.equal(resolveApprovalProfile({ ORCA_OMP_SOURCE_AGENT_DIR: "/home/u/.pi/agent" }), "default");
  assert.equal(resolveApprovalProfile({ HOME: "/home/u", ORCA_OMP_SOURCE_AGENT_DIR: "/home/u/.omp/profiles/dev/agent" }), "dev");
  assert.equal(resolveApprovalProfile({ HOME: "/home/u", ORCA_OMP_SOURCE_AGENT_DIR: "/home/u/.pi/profiles/review/agent" }), "review");
  assert.equal(
    resolveApprovalProfile({ HOME: "/home/u", ORCA_OMP_SOURCE_AGENT_DIR: "/other/.omp/profiles/dev/agent" }),
    `dir:${path.resolve("/other/.omp/profiles/dev/agent")}`,
  );
  assert.equal(resolveApprovalProfile({ ORCA_OMP_SOURCE_AGENT_DIR: "/a/agent" }), `dir:${path.resolve("/a/agent")}`);
  assert.equal(resolveApprovalProfile({ ORCA_OMP_SOURCE_AGENT_DIR: "/a/nested/../agent" }), `dir:${path.resolve("/a/agent")}`);
  assert.notEqual(
    resolveApprovalProfile({ ORCA_OMP_SOURCE_AGENT_DIR: "/a/agent" }),
    resolveApprovalProfile({ ORCA_OMP_SOURCE_AGENT_DIR: "/b/agent" }),
  );
});

test("two open AllowList instances merge sequential permanent writes atomically", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-allow-merge-"));
  const file = path.join(dir, "allow.json");
  try {
    const first = new AllowList(file);
    const second = new AllowList(file);
    first.rememberPermanent("bash", "git push -f origin first", CWD);
    second.rememberPermanent("bash", "git push -f origin second", CWD);

    const saved: unknown = JSON.parse(fs.readFileSync(file, "utf-8"));
    assert.ok(saved && typeof saved === "object" && "permanent" in saved);
    assert.ok(Array.isArray(saved.permanent));
    const keys = saved.permanent.map((entry: unknown) => {
      assert.ok(entry && typeof entry === "object" && "key" in entry);
      return entry.key;
    });
    assert.deepEqual(keys.sort(), [
      "git push -f origin first",
      "git push -f origin second",
    ]);
    assert.deepEqual(fs.readdirSync(dir), ["allow.json"]);
  } finally {
    cleanup(dir);
  }
});

test("independent processes serialize permanent writes and preserve 0600", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-process-save-"));
  const file = path.join(dir, "allow.json");
  const lock = `${file}.lock`;
  fs.writeFileSync(file, JSON.stringify({ permanent: [] }), { mode: 0o600 });
  fs.writeFileSync(lock, "");
  const previousUmask = process.umask(0o022);
  const modulePath = path.join(process.cwd(), "src", "allowlist.ts");
  const source = `
    import { AllowList } from ${JSON.stringify(modulePath)};
    const list = new AllowList(process.env.ALLOW_FILE);
    console.log("ready");
    list.rememberPermanent("bash", process.env.ENTRY_KEY, process.env.TEST_CWD);
  `;
  const spawnWriter = (entryKey: string) => Bun.spawn([process.execPath, "-e", source], {
    env: { ALLOW_FILE: file, ENTRY_KEY: entryKey, TEST_CWD: CWD },
    stdout: "pipe",
    stderr: "pipe",
  });
  const children = [spawnWriter("git push -f origin first"), spawnWriter("git push -f origin second")];
  try {
    const readers = children.map((child) => child.stdout.getReader());
    const ready = await Promise.all(readers.map((reader) => reader.read()));
    assert.ok(ready.every((chunk) => !chunk.done));
    fs.unlinkSync(lock);

    const exitCodes = await Promise.all(children.map((child) => child.exited));
    assert.deepEqual(exitCodes, [0, 0]);
    const saved: unknown = JSON.parse(fs.readFileSync(file, "utf-8"));
    assert.ok(saved && typeof saved === "object" && "permanent" in saved);
    assert.ok(Array.isArray(saved.permanent));
    const keys = saved.permanent.map((entry: unknown) => {
      assert.ok(entry && typeof entry === "object" && "key" in entry);
      return entry.key;
    });
    assert.deepEqual(keys.sort(), [
      "git push -f origin first",
      "git push -f origin second",
    ]);
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    assert.equal(fs.existsSync(lock), false);
  } finally {
    try {
      fs.unlinkSync(lock);
    } catch {
      // The parent or a child already released it.
    }
    for (const child of children) {
      if (child.exitCode === null) child.kill();
    }
    await Promise.allSettled(children.map((child) => child.exited));
    process.umask(previousUmask);
    cleanup(dir);
  }
});

test("stale locks are reclaimed and new allow files default to 0600", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-stale-lock-"));
  const file = path.join(dir, "allow.json");
  const lock = `${file}.lock`;
  try {
    fs.writeFileSync(lock, "stale");
    const stale = new Date(Date.now() - 20_000);
    fs.utimesSync(lock, stale, stale);
    const list = new AllowList(file);
    list.rememberPermanent("bash", "git push -f origin feature", CWD);

    assert.equal(fs.existsSync(lock), false);
    assert.equal(list.isAllowed("bash", "git push -f origin feature", CWD), true);
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  } finally {
    cleanup(dir);
  }
});

test("session tier is cwd-scoped and unaffected by pattern/domain", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-allow-"));
  const file = path.join(dir, "allow.json");
  try {
    const list = new AllowList(file);
    list.rememberSession("bash", "chmod 600 ~/.draft", CWD);
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.draft", CWD), true);
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.draft", "/other"), false);
  } finally {
    cleanup(dir);
  }
});

test("session and permanent grants are isolated by approval profile", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-allow-"));
  const file = path.join(dir, "allow.json");
  let profile = "profile-a";
  try {
    const list = new AllowList(file, undefined, () => profile);
    list.rememberSession("bash", "chmod 600 ~/.draft", CWD);
    list.rememberPermanent("bash", "chmod 600 ~/.draft", CWD);

    profile = "profile-b";
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.draft", CWD), false);

    profile = "profile-a";
    assert.equal(list.isAllowed("bash", "chmod 600 ~/.draft", CWD), true);
    const saved: unknown = JSON.parse(fs.readFileSync(file, "utf-8"));
    assert.ok(saved && typeof saved === "object" && "permanent" in saved);
    assert.ok(Array.isArray(saved.permanent));
    const entry: unknown = saved.permanent[0];
    assert.ok(entry && typeof entry === "object" && "profile" in entry);
    assert.equal(entry.profile, "profile-a");
  } finally {
    cleanup(dir);
  }
});

// ── REVIEW B3: scoped entries enforce every constraint ────────────────

test("combined pattern+domain entries reject single-side matches", () => {
  const domain = "/home/jay/projects";
  const { list, dir } = makeList([
    {
      tool: "bash",
      key: "chmod 600 file",
      cwd: CWD,
      timestamp: "2026-01-01",
      pattern: "chmod ** /home/jay/projects/**",
      domain,
    },
  ]);
  try {
    // Both constraints satisfied → allowed.
    assert.equal(
      list.isAllowed("bash", "chmod 600 /home/jay/projects/app/secret.env", CWD),
      true,
    );
    // Pattern matches but the target escapes the domain → rejected.
    assert.equal(list.isAllowed("bash", "chmod 600 /etc/hosts", CWD), false);
    // Domain satisfied but the command is not chmod → rejected.
    assert.equal(list.isAllowed("bash", "rm /home/jay/projects/app/file", CWD), false);
  } finally {
    cleanup(dir);
  }
});

test("exact keys outside their scope are rejected", () => {
  const { list, dir } = makeList([
    {
      tool: "bash",
      key: "rm -rf /tmp/x",
      cwd: CWD,
      timestamp: "2026-01-01",
      pattern: "chmod **",
    },
  ]);
  try {
    // Key+cwd match exactly, but the command violates the pattern scope.
    assert.equal(list.isAllowed("bash", "rm -rf /tmp/x", CWD), false);
  } finally {
    cleanup(dir);
  }
});

test("command globs reject extra command segments and honor negation", () => {
  const { list, dir } = makeList([
    {
      tool: "bash",
      key: "chmod 600 file",
      cwd: CWD,
      timestamp: "2026-01-01",
      pattern: "chmod ** **",
    },
  ]);
  const { list: negated, dir: negatedDir } = makeList([
    {
      tool: "bash",
      key: "legacy",
      cwd: CWD,
      timestamp: "2026-01-01",
      pattern: "!rm *",
    },
  ]);
  try {
    // `**` spans a whole argument (incl. `/`) but never whitespace or
    // separators — compound commands can never satisfy it.
    assert.equal(list.isAllowed("bash", "chmod 600 file; rm -rf /tmp/x", CWD), false);
    assert.equal(list.isAllowed("bash", "chmod 600 file && ls", CWD), false);
    assert.equal(list.isAllowed("bash", "chmod 600 file", CWD), true);
    // `*` stays inside one argument and never crosses `/` or whitespace.
    const { list: singleStar, dir: singleDir } = makeList([
      {
        tool: "bash",
        key: "k",
        cwd: CWD,
        timestamp: "2026-01-01",
        pattern: "chmod *",
      },
    ]);
    try {
      assert.equal(singleStar.isAllowed("bash", "chmod 600", CWD), true);
      assert.equal(singleStar.isAllowed("bash", "chmod 600 file", CWD), false);
      assert.equal(singleStar.isAllowed("bash", "chmod a/x", CWD), false);
    } finally {
      cleanup(singleDir);
    }
    // Negated pattern: any `rm …` segment — even in a compound — fails.
    assert.equal(negated.isAllowed("bash", "rm file", CWD), false);
    assert.equal(negated.isAllowed("bash", "rm file; ls", CWD), false);
    assert.equal(negated.isAllowed("bash", "ls -la", CWD), true);
  } finally {
    cleanup(dir);
    cleanup(negatedDir);
  }
});

// ── REVIEW B4: full target extraction and realpath containment ────────

test("domain matching handles mixed targets, spaces, links, and cwd", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-domain-"));
  const domain = path.join(root, "domain");
  const outside = path.join(root, "outside");
  fs.mkdirSync(domain);
  fs.mkdirSync(outside);
  fs.mkdirSync(path.join(domain, "sub"));
  fs.writeFileSync(path.join(domain, "my file.txt"), "x");
  fs.writeFileSync(path.join(outside, "secret"), "x");
  fs.symlinkSync(path.join(outside, "secret"), path.join(domain, "escape"));
  const { list, dir } = makeList([
    {
      tool: "bash",
      key: "entry",
      cwd: CWD,
      timestamp: "2026-01-01",
      domain,
    },
  ]);
  try {
    // Mixed relative + absolute targets, all inside → allowed.
    assert.equal(
      list.isAllowed("bash", `cp file1 sub/file2 ${domain}/dest`, domain),
      true,
    );
    // Quoted filename with spaces resolves inside the domain.
    assert.equal(list.isAllowed("bash", 'chmod 600 "my file.txt"', domain), true);
    // One target outside the domain rejects the whole command.
    assert.equal(list.isAllowed("bash", `cp file1 ${outside}/secret ${domain}/d`, domain), false);
    // In-domain symlink pointing outside fails canonical containment.
    assert.equal(list.isAllowed("bash", "chmod 600 escape", domain), false);
    // Same relative command resolves differently per execution cwd.
    // Unquoted spaces split into two targets, both still in-domain.
    assert.equal(list.isAllowed("bash", "chmod 600 my file.txt", domain), true);
    assert.equal(list.isAllowed("bash", "chmod 600 secret", outside), false);
    // Dynamic targets cannot be proven in-domain → normal approval.
    assert.equal(list.isAllowed("bash", "chmod 600 $UNKNOWN_VAR/file", domain), false);
  } finally {
    cleanup(dir);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ── Suggestion: permanent entries persist exact shape ─────────────────

test("rememberPermanent writes exact tool/key/cwd/timestamp entries", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-allow-"));
  const file = path.join(dir, "allow.json");
  try {
    const list = new AllowList(file);
    list.rememberPermanent("bash", "chmod 600 ~/.draft", CWD);
    const stored = JSON.parse(fs.readFileSync(file, "utf-8"));
    assert.equal(stored.permanent.length, 1);
    const entry = stored.permanent[0];
    assert.deepEqual(Object.keys(entry).sort(), ["cwd", "key", "profile", "timestamp", "tool"]);
    assert.equal(entry.profile, "default");
    assert.equal(entry.tool, "bash");
    assert.equal(entry.key, "chmod 600 ~/.draft");
    assert.equal(entry.cwd, CWD);
    assert.equal(typeof entry.timestamp, "string");
  } finally {
    cleanup(dir);
  }
});

test("domain entries see sort/git file targets and reject out-of-domain operands", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-sortdom-"));
  const domain = path.join(root, "domain");
  const outside = path.join(root, "outside");
  try {
    fs.mkdirSync(domain); fs.mkdirSync(outside);
    const { list } = makeList([
      { tool: "bash", key: "sort", cwd: root, timestamp: "t", domain },
    ]);
    // sort input+output in-domain → allowed.
    assert.equal(
      list.isAllowed("bash", `sort -o ${domain}/out.tsv ${domain}/in.tsv`, root),
      true,
    );
    // sort operand outside the domain → domain check fails → not allowed.
    assert.equal(
      list.isAllowed("bash", `sort -o ${domain}/out.tsv ${outside}/in.tsv`, root),
      false,
    );
    // git -C outside the domain → not allowed.
    assert.equal(list.isAllowed("bash", `git -C ${outside} status`, root), false);
    assert.equal(list.isAllowed("bash", `git -C ${domain} status`, root), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("domain check resolves .. through symlinks like the filesystem does", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-semdom-"));
  const domain = path.join(root, "a");
  try {
    fs.mkdirSync(domain);
    fs.writeFileSync(path.join(domain, "note"), "A");
    fs.writeFileSync(path.join(root, "note"), "B");
    fs.symlinkSync("/etc", path.join(domain, "l"));
    const { list } = makeList([
      { tool: "bash", key: "cat", cwd: domain, timestamp: "t", domain },
    ]);
    // Realpath semantics: l → /etc, .. → / — the open file is /note,
    // OUTSIDE the domain.  Lexical folding would answer a/note (inside).
    assert.equal(
      list.isAllowed("bash", "cat l/../note", domain),
      false,
      "domain must use realpath-ordered resolution",
    );
    // A link staying inside the domain keeps working.
    fs.symlinkSync(domain, path.join(domain, "self"));
    assert.equal(list.isAllowed("bash", "cat self/note", domain), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("command globs tokenize arguments — quoted and escaped space filenames match", () => {
  const { list } = makeList([
    { tool: "bash", key: "cat", cwd: CWD, timestamp: "t", pattern: "cat *" },
  ]);
  const { list: neg } = makeList([
    { tool: "bash", key: "x", cwd: CWD, timestamp: "t", pattern: "!cat *" },
  ]);
  const { list: wide } = makeList([
    { tool: "bash", key: "cat", cwd: CWD, timestamp: "t", pattern: "cat **" },
  ]);

  // `cat *` must match the SAME filename written three legal ways.
  assert.equal(list.isAllowed("bash", "cat 'a file.txt'", CWD), true, "quoted");
  assert.equal(list.isAllowed("bash", 'cat "a file.txt"', CWD), true, "double-quoted");
  assert.equal(list.isAllowed("bash", "cat a\\ file.txt", CWD), true, "escaped");

  // `*` never crosses `/`, so a spaced PATH still needs `**`.
  assert.equal(list.isAllowed("bash", "cat 'a dir/file'", CWD), false);
  assert.equal(wide.isAllowed("bash", "cat 'a dir/file'", CWD), true);

  // Two independent arguments are never swallowed by one wildcard.
  assert.equal(list.isAllowed("bash", "cat a b", CWD), false);
  assert.equal(wide.isAllowed("bash", "cat a b", CWD), false);

  // Negation sees through quotes too — a protected space filename fails.
  assert.equal(neg.isAllowed("bash", "cat 'a file.txt'", CWD), false, "negated quoted");
  assert.equal(neg.isAllowed("bash", "cat a\\ file.txt", CWD), false, "negated escaped");
  // …and still applies per program inside a compound.
  assert.equal(neg.isAllowed("bash", "cat a; ls", CWD), false);
  assert.equal(neg.isAllowed("bash", "ls -la", CWD), true);
});

test("command globs distinguish full paths from same-name programs", () => {
  const { list } = makeList([
    { tool: "bash", key: "x", cwd: CWD, timestamp: "t", pattern: "/usr/bin/sort" },
  ]);
  const { list: neg } = makeList([
    { tool: "bash", key: "x", cwd: CWD, timestamp: "t", pattern: "!/usr/bin/sort ** ** **" },
  ]);
  try {
    // The rule names the full path — only that program matches.
    assert.equal(list.isAllowed("bash", "/usr/bin/sort", CWD), true);
    assert.equal(list.isAllowed("bash", "sort", CWD), false, "bare sort is a different program");
    assert.equal(list.isAllowed("bash", "/opt/bin/sort", CWD), false, "other-dir sort differs");
    // Negation: /usr/bin/sort is rejected while bare sort is untouched.
    assert.equal(neg.isAllowed("bash", "/usr/bin/sort -o out in", CWD), false);
    assert.equal(neg.isAllowed("bash", "sort -o out in", CWD), true);
    assert.equal(neg.isAllowed("bash", "ls -la", CWD), true);
  } finally {
    // makeList dirs are temp files — no explicit cleanup needed per existing tests
  }
});

test("domain entries cover input redirection and attached output spellings", () => {
  const dir = "/home/jay/projects";
  const { list } = makeList([
    { tool: "bash", key: "sort", cwd: dir, timestamp: "t", domain: dir },
  ]);
  try {
    assert.equal(list.isAllowed("bash", "sort -oout.tsv in.tsv", dir), true);
    assert.equal(list.isAllowed("bash", "sort < /etc/passwd", dir), false,
      "input redirect outside domain");
    assert.equal(list.isAllowed("bash", "sort -o/etc/x in.tsv", dir), false,
      "attached output outside domain");
    assert.equal(list.isAllowed("bash", "sort -o out.tsv < /etc/passwd", dir), false,
      "spelled-out option + outside input both defeat");
  } finally {}
});

test("write/edit domain targets resolve .. through symlinks (no early path.resolve)", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-wdom-"));
  const domain = path.join(root, "a");
  try {
    fs.mkdirSync(domain);
    fs.writeFileSync(path.join(domain, "note"), "A");
    fs.writeFileSync(path.join(root, "note"), "B");
    fs.symlinkSync("/etc", path.join(domain, "l"));
    const { list } = makeList([
      { tool: "write", key: "__domain-only__", cwd: domain, timestamp: "t", domain },
    ]);
    // Raw path goes to the shared resolver: l → /etc, .. → /, so the write
    // lands on /note — outside the domain despite the lexical fold.
    assert.equal(list.isAllowed("write", "l/../note", domain), false,
      "write tool must not pre-fold .. lexically");
    // An ordinary in-domain file is unaffected.
    assert.equal(list.isAllowed("write", "note", domain), true);
    // A configured ~/ domain root expands exactly once.
    const { list: home } = makeList([
      { tool: "write", key: "__domain-only__", cwd: domain, timestamp: "t", domain: "~" },
    ]);
    assert.equal(home.isAllowed("write", `${os.homedir()}/note`, domain), true,
      "~ domain root resolves to the home directory");
    assert.equal(home.isAllowed("write", "/etc/passwd", domain), false,
      "an out-of-home absolute target is outside the ~ domain");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("unresolvable domain roots grant nothing, even from the entry cwd (V3)", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-vdom-"));
  const domain = path.join(root, "a");
  try {
    fs.mkdirSync(domain);
    fs.writeFileSync(path.join(domain, "note"), "x");
    for (const bad of ["", "$SOME_UNSET_VAR", "~definitely-no-such-user-xyz"]) {
      const { list } = makeList([
        { tool: "write", key: "__domain-only__", cwd: domain, timestamp: "t", domain: bad },
      ]);
      assert.equal(list.isAllowed("write", "note", domain), false,
        `domain ${JSON.stringify(bad)} must not resolve against cwd`);
    }
    // A valid ~ domain still matches its own files.
    const { list: home } = makeList([
      { tool: "write", key: "__domain-only__", cwd: domain, timestamp: "t", domain: "~" },
    ]);
    assert.equal(home.isAllowed("write", `${os.homedir()}/note`, domain), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("home-prefixed targets keep original components through symlinked dirs (V4)", () => {
  // Build the scenario inside the real home so a ~/ domain applies.
  const root = fs.mkdtempSync(path.join(os.homedir(), ".smart-approve-v4-"));
  const domain = path.join(root, "a");
  try {
    fs.mkdirSync(domain);
    fs.writeFileSync(path.join(root, "note"), "B");
    fs.symlinkSync("/etc", path.join(domain, "l"));
    const { list } = makeList([
      { tool: "write", key: "__domain-only__", cwd: domain, timestamp: "t", domain: "~" },
    ]);
    // Absolute, home-prefixed, and relative spellings of the SAME file must
    // agree: l → /etc, .. → /, so the write lands on /note — outside ~.
    const abs = `${domain}/l/../note`;
    const homePref = `~${abs.slice(os.homedir().length)}`; // slice, not path.relative (which folds ..)
    assert.equal(list.isAllowed("write", abs, domain), false, "absolute form");
    assert.equal(list.isAllowed("write", homePref, domain), false,
      "~/ form must keep the .. component (path.join would fold it away)");
    assert.equal(list.isAllowed("write", "l/../note", domain), false, "relative form");
    // Sanity: a real in-home file is still allowed by every spelling.
    fs.writeFileSync(path.join(domain, "note"), "A");
    assert.equal(list.isAllowed("write", `${domain}/note`, domain), true);
    assert.equal(list.isAllowed("write", `~${path.join(domain, "note").slice(os.homedir().length)}`, domain), true);
    assert.equal(list.isAllowed("write", "note", domain), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
