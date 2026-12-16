import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { evaluateTermuxCompatibility, TermuxCompatibilityReport } from "./termuxAdapter.js";

const REPO_SLUG_RE = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/;
const SAFE_CLI_ARG_RE = /^[a-zA-Z0-9_./:=+-]{1,64}$/;

const CATEGORY_QUERIES: Record<string, string> = {
  all: "",
  cti: "threat intelligence cti ioc",
  scanner: "vulnerability scanner security",
  osint: "osint reconnaissance",
  network: "network security packet scanner",
  web: "web security scanner",
  forensics: "digital forensics incident response",
  malware: "malware analysis yara",
};

const UNTRUSTED_SCRIPT_NAMES = new Set([
  "install.sh",
  "setup.sh",
  "setup.py",
  "Makefile",
  "install.ps1",
  "bootstrap.sh",
]);
const MANIFEST_NAMES = new Set([
  "requirements.txt",
  "pyproject.toml",
  "package.json",
  "Cargo.toml",
  "go.mod",
  "Dockerfile",
  "docker-compose.yml",
]);

const DANGEROUS_PATTERNS: Array<{ re: RegExp; desc: string }> = [
  { re: /(curl|wget)\s+[^\n|]+\|\s*(sh|bash)/i, desc: "Pipes remote download directly into shell (curl/wget | sh)" },
  { re: /\bsudo\b/i, desc: "Requests elevated sudo privileges" },
  { re: /\brm\s+-rf\b/i, desc: "Contains recursive force delete (rm -rf)" },
  { re: /\b(os\.system|subprocess\.(run|Popen|call))\b/, desc: "Executes subprocess/system commands during setup" },
  { re: /\b(eval|exec)\s*\(/, desc: "Uses dynamic eval()/exec()" },
];

export interface StoreToolRecord {
  id: string;
  name: string;
  full_name: string;
  source_url: string;
  version: string;
  install_method: string;
  install_path: string;
  isolated_env_path: string;
  os_compatibility: string[];
  license: string;
  language: string;
  status: string;
  entrypoint: string;
  manifests: string[];
  dependencies: string[];
  warnings: string[];
  install_log: string[];
  termux_compatibility: TermuxCompatibilityReport;
  installed_at: string;
  updated_at: string;
}

export class GitHubRateLimitError extends Error {
  statusCode = 429;
}

export function normalizeGitHubRepoInput(rawInput: string) {
  const text = (rawInput || "").trim();
  if (!text) {
    throw new Error("Repository URL or owner/repo slug is required");
  }

  let requestedRef = "";
  if (!text.includes("://") && !text.startsWith("github.com/")) {
    const cleaned = text.replace(/\.git$/, "").replace(/^\/+|\/+$/g, "");
    if (!REPO_SLUG_RE.test(cleaned) || cleaned.includes("..")) {
      throw new Error("Invalid GitHub repository format. Use owner/repo or https://github.com/owner/repo");
    }
    const [owner, repo] = cleaned.split("/", 2);
    return {
      full_name: `${owner}/${repo}`,
      owner,
      repo,
      normalized_url: `https://github.com/${owner}/${repo}`,
      requested_ref: "",
    };
  }

  const urlStr = text.startsWith("github.com/") ? `https://${text}` : text;
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    throw new Error("Malformed GitHub URL");
  }

  if (!["http:", "https:"].includes(parsed.protocol) || !["github.com", "www.github.com"].includes(parsed.hostname.toLowerCase())) {
    throw new Error("Only https://github.com/owner/repo URLs are permitted");
  }

  const parts = parsed.pathname.split("/").filter(Boolean);
  if (parts.length < 2) {
    throw new Error("GitHub URL must include both owner and repository name");
  }

  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/, "");
  const slug = `${owner}/${repo}`;
  if (!REPO_SLUG_RE.test(slug) || slug.includes("..")) {
    throw new Error("Invalid GitHub owner or repository name");
  }

  if (parts.length >= 4 && (parts[2] === "tree" || parts[2] === "blob")) {
    requestedRef = parts[3];
  }

  return {
    full_name: slug,
    owner,
    repo,
    normalized_url: `https://github.com/${slug}`,
    requested_ref: requestedRef,
  };
}

function commandExists(cmd: string): boolean {
  try {
    const checker = process.platform === "win32" ? "where" : "which";
    execFileSync(checker, [cmd], { stdio: "ignore", timeout: 1500 });
    return true;
  } catch {
    return false;
  }
}

function extractReadmeCommands(readmeText: string): string[] {
  const cmds: string[] = [];
  for (const line of readmeText.split(/\r?\n/)) {
    const s = line.trim();
    if (
      ["pip install", "pip3 install", "python -m pip", "npm install", "git clone", "cargo install", "go install", "pkg install", "docker "].some((p) =>
        s.startsWith(p)
      )
    ) {
      if (!cmds.includes(s)) cmds.push(s.slice(0, 160));
    }
    if (cmds.length >= 8) break;
  }
  return cmds;
}

function parseDependencies(manifests: Record<string, string>): string[] {
  const deps: string[] = [];
  if (manifests["requirements.txt"]) {
    for (const line of manifests["requirements.txt"].split(/\r?\n/)) {
      const clean = line.trim();
      if (clean && !clean.startsWith("#") && !clean.startsWith("-")) {
        deps.push(clean.split(";")[0].trim().slice(0, 80));
      }
    }
  }
  if (manifests["package.json"]) {
    try {
      const pkg = JSON.parse(manifests["package.json"]) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      for (const group of [pkg.dependencies, pkg.devDependencies]) {
        if (group && typeof group === "object") {
          for (const [k, v] of Object.entries(group)) {
            deps.push(`${k}@${v}`);
          }
        }
      }
    } catch {
      // ignore invalid package.json
    }
  }
  return deps.slice(0, 40);
}

export class GitHubToolStoreService {
  private readonly toolsDir: string;
  private readonly registryPath: string;
  private readonly releaseCache = new Map<string, { ts: number; tag: string }>();
  private readonly tools = new Map<string, StoreToolRecord>();

  constructor(dataDir = path.resolve("data")) {
    this.toolsDir = path.resolve(dataDir, "tools");
    this.registryPath = path.resolve(dataDir, "store_tools.json");
    fs.mkdirSync(this.toolsDir, { recursive: true });
    this.loadRegistry();
  }

  private loadRegistry() {
    try {
      if (fs.existsSync(this.registryPath)) {
        const parsed = JSON.parse(fs.readFileSync(this.registryPath, "utf-8")) as StoreToolRecord[];
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (item?.id) this.tools.set(item.id, item);
          }
        }
      }
    } catch {
      // start with clean registry if unreadable
    }
  }

  private saveRegistry() {
    fs.mkdirSync(path.dirname(this.registryPath), { recursive: true });
    fs.writeFileSync(this.registryPath, JSON.stringify(Array.from(this.tools.values()), null, 2));
  }

  private ghHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "User-Agent": "SecurityAgentPolytechnic/1.2",
    };
    const token = process.env.GITHUB_TOKEN?.trim();
    if (token) headers.Authorization = `Bearer ${token}`;
    return headers;
  }

  private async handleGhResponse(resp: globalThis.Response) {
    const remainingRaw = resp.headers.get("x-ratelimit-remaining");
    const resetRaw = resp.headers.get("x-ratelimit-reset");
    const limitRaw = resp.headers.get("x-ratelimit-limit");
    if ((resp.status === 403 || resp.status === 429) && (remainingRaw === "0" || resp.status === 429)) {
      const resetStr = resetRaw && /^\d+$/.test(resetRaw) ? ` (resets at ${new Date(Number(resetRaw) * 1000).toISOString().slice(11, 19)} UTC)` : "";
      throw new GitHubRateLimitError(
        `GitHub REST API rate limit exceeded${resetStr}. Set GITHUB_TOKEN in environment for higher quota.`
      );
    }
    if (!resp.ok) {
      throw new Error(`GitHub API returned HTTP ${resp.status}`);
    }
    return {
      remaining: remainingRaw && /^\d+$/.test(remainingRaw) ? Number(remainingRaw) : null,
      limit: limitRaw && /^\d+$/.test(limitRaw) ? Number(limitRaw) : 60,
      reset_at: resetRaw,
    };
  }

  private async getLatestReleaseCached(fullName: string, remainingHint: number | null = null): Promise<string | null> {
    const cached = this.releaseCache.get(fullName);
    const now = Date.now();
    if (cached && now - cached.ts < 900_000) return cached.tag;
    if (remainingHint !== null && remainingHint <= 10) return null;
    try {
      const resp = await fetch(`https://api.github.com/repos/${fullName}/releases/latest`, {
        headers: this.ghHeaders(),
        signal: AbortSignal.timeout(6000),
      });
      if (resp.ok) {
        const data = (await resp.json()) as { tag_name?: string };
        if (data.tag_name) {
          this.releaseCache.set(fullName, { ts: now, tag: data.tag_name });
          return data.tag_name;
        }
      }
    } catch {
      // fallback gracefully
    }
    return null;
  }

  private async fetchTextContent(fullName: string, filePath: string): Promise<string> {
    try {
      const resp = await fetch(`https://api.github.com/repos/${fullName}/contents/${filePath}`, {
        headers: this.ghHeaders(),
        signal: AbortSignal.timeout(8000),
      });
      if (!resp.ok) return "";
      const data = (await resp.json()) as { encoding?: string; content?: string };
      if (data.encoding === "base64" && data.content) {
        return Buffer.from(data.content, "base64").toString("utf-8").slice(0, 32000);
      }
    } catch {
      // ignore missing/binary content
    }
    return "";
  }

  async search(query: string, category = "all", limit = 12) {
    const qBase = (query || "").trim() || "cybersecurity threat intelligence scanner";
    const catExtra = CATEGORY_QUERIES[(category || "all").toLowerCase()] || "";
    const effectiveQ = catExtra ? `${qBase} ${catExtra}` : qBase;
    const perPage = Math.min(Math.max(Number(limit) || 12, 1), 30);

    const resp = await fetch(
      `https://api.github.com/search/repositories?q=${encodeURIComponent(effectiveQ)}&sort=stars&order=desc&per_page=${perPage}`,
      { headers: this.ghHeaders(), signal: AbortSignal.timeout(12000) }
    );
    const rateLimit = await this.handleGhResponse(resp);
    const payload = (await resp.json()) as { total_count: number; items: Array<Record<string, unknown>> };

    const items = await Promise.all(
      (payload.items || []).map(async (repo, idx) => {
        const fullName = String(repo.full_name);
        const lang = String(repo.language || "Unknown");
        const licenseObj = repo.license as { spdx_id?: string } | null;
        const ownerObj = (repo.owner as { login?: string; avatar_url?: string; html_url?: string } | null) || {};
        const relTag = idx < 5 ? await this.getLatestReleaseCached(fullName, rateLimit.remaining) : null;
        const defaultBranch = String(repo.default_branch || "main");
        return {
          id: fullName.replace("/", "__").toLowerCase(),
          full_name: fullName,
          name: String(repo.name),
          owner: {
            login: ownerObj.login || fullName.split("/")[0],
            avatar_url: ownerObj.avatar_url || "",
            html_url: ownerObj.html_url || `https://github.com/${fullName.split("/")[0]}`,
          },
          description: String(repo.description || ""),
          html_url: String(repo.html_url),
          stars: Number(repo.stargazers_count || 0),
          language: lang,
          license: licenseObj?.spdx_id || "Unspecified",
          latest_release: relTag || defaultBranch,
          topics: Array.isArray(repo.topics) ? repo.topics.slice(0, 6) : [],
          default_branch: defaultBranch,
          updated_at: String(repo.updated_at || ""),
          os_compatibility: ["Python", "Go", "Rust", "JavaScript", "TypeScript"].includes(lang)
            ? ["linux", "windows", "macos", "android_termux"]
            : ["linux", "docker"],
        };
      })
    );

    return { total_count: payload.total_count, rate_limit: rateLimit, items };
  }

  async inspectRepo(rawInput: string) {
    const norm = normalizeGitHubRepoInput(rawInput);
    const fullName = norm.full_name;

    const repoResp = await fetch(`https://api.github.com/repos/${fullName}`, {
      headers: this.ghHeaders(),
      signal: AbortSignal.timeout(12000),
    });
    if (repoResp.status === 404) {
      throw new Error(`Repository '${fullName}' not found on GitHub`);
    }
    await this.handleGhResponse(repoResp);
    const repo = (await repoResp.json()) as Record<string, unknown>;

    const releaseTag = await this.getLatestReleaseCached(fullName);
    const contentsResp = await fetch(`https://api.github.com/repos/${fullName}/contents`, {
      headers: this.ghHeaders(),
      signal: AbortSignal.timeout(10000),
    });
    const rawContents = contentsResp.ok ? await contentsResp.json() : [];
    const rootEntries = Array.isArray(rawContents)
      ? rawContents.slice(0, 60).map((f: Record<string, unknown>) => ({
          name: String(f.name || ""),
          type: String(f.type || "file"),
          size: Number(f.size || 0),
        }))
      : [];
    const files = rootEntries.map((e) => e.name);

    let readmeText = "";
    try {
      const rdResp = await fetch(`https://api.github.com/repos/${fullName}/readme`, {
        headers: this.ghHeaders(),
        signal: AbortSignal.timeout(8000),
      });
      if (rdResp.ok) {
        const rd = (await rdResp.json()) as { encoding?: string; content?: string };
        if (rd.encoding === "base64" && rd.content) {
          readmeText = Buffer.from(rd.content, "base64").toString("utf-8").slice(0, 16000);
        }
      }
    } catch {
      // no README
    }

    const manifests: Record<string, string> = {};
    for (const f of files) {
      if (MANIFEST_NAMES.has(f)) {
        manifests[f] = await this.fetchTextContent(fullName, f);
      }
    }

    const untrustedScripts: Array<{ file: string; preview: string; risk_flags: string[] }> = [];
    const warnings: string[] = [];

    for (const f of files) {
      if (UNTRUSTED_SCRIPT_NAMES.has(f)) {
        const content = await this.fetchTextContent(fullName, f);
        const hits = DANGEROUS_PATTERNS.filter((p) => p.re.test(content)).map((p) => p.desc);
        untrustedScripts.push({ file: f, preview: content.slice(0, 800), risk_flags: hits });
        warnings.push(`Contains ${f} — inspected only; never auto-executed (${hits.length ? hits.join("; ") : "manual review required"}).`);
      }
    }

    if (manifests["package.json"]) {
      try {
        const pkg = JSON.parse(manifests["package.json"]) as { scripts?: Record<string, string> };
        const scripts = pkg.scripts || {};
        const lifecycle = ["preinstall", "install", "postinstall", "prepare"].filter((k) => k in scripts);
        if (lifecycle.length > 0) {
          const picked: Record<string, string> = {};
          for (const k of lifecycle) picked[k] = scripts[k];
          untrustedScripts.push({
            file: "package.json (lifecycle scripts)",
            preview: JSON.stringify(picked, null, 2),
            risk_flags: [`Defines npm lifecycle hooks: ${lifecycle.join(", ")}`],
          });
          warnings.push(`package.json defines lifecycle hooks (${lifecycle.join(", ")}) — installer enforces '--ignore-scripts'.`);
        }
      } catch {
        // ignore invalid JSON
      }
    }

    if (repo.archived) {
      warnings.push("Repository is archived and no longer maintained upstream.");
    }

    const language = String(repo.language || "Unknown");
    const topics = Array.isArray(repo.topics) ? (repo.topics as string[]) : [];
    const deps = parseDependencies(manifests);
    const termuxReport = evaluateTermuxCompatibility({
      repoName: String(repo.name || norm.repo),
      language,
      files,
      manifests,
      readmeText,
      topics,
    });

    const methods: string[] = [];
    if (files.some((f) => ["requirements.txt", "pyproject.toml", "setup.py"].includes(f))) methods.push("pip");
    if (files.includes("package.json")) methods.push("npm");
    if (files.includes("Cargo.toml")) methods.push("cargo");
    if (files.includes("go.mod")) methods.push("go");
    if (files.includes("Dockerfile") || files.includes("docker-compose.yml")) methods.push("docker");
    if (termuxReport.app_type === "native_pkg") methods.push("pkg");
    if (files.some((f) => UNTRUSTED_SCRIPT_NAMES.has(f))) methods.push("native_script_manual");
    if (methods.length === 0) methods.push("git_source_only");

    const supportedOs = ["linux", "windows", "macos"];
    if (termuxReport.compatibility === "compatible" || termuxReport.compatibility === "compatible_with_deps") {
      supportedOs.push("android_termux");
    } else if (termuxReport.compatibility === "proot_required") {
      supportedOs.push("android_termux_proot");
    }

    const toolId = fullName.replace("/", "__").toLowerCase();
    const targetDir = path.resolve(this.toolsDir, toolId);
    const selectedMethod = files.includes("package.json")
      ? "npm_isolated_ignore_scripts"
      : files.includes("requirements.txt") || files.includes("pyproject.toml")
      ? "python_venv"
      : "git_clone_source_only";

    const steps = [
      `Shallow clone https://github.com/${fullName}.git (branch ${norm.requested_ref || String(repo.default_branch || "main")}) into isolated path ${targetDir}`,
      "Verify cloned manifests and block automatic execution of setup.py / install.sh / npm lifecycle hooks",
    ];
    if (selectedMethod === "python_venv") {
      steps.push(`Create isolated Python virtual environment at ${path.join(targetDir, ".venv")} and install requirements.txt if pip is present`);
    } else if (selectedMethod === "npm_isolated_ignore_scripts") {
      steps.push("Install Node.js dependencies cleanly via 'npm install --ignore-scripts --omit=dev' inside the isolated directory");
    }
    steps.push("Register tool metadata, manifests, and compatibility profile in local installed applications library");

    const riskLevel = untrustedScripts.some((s) => s.risk_flags.length > 0)
      ? "high"
      : untrustedScripts.length > 0
      ? "medium"
      : "low";
    const ownerObj = (repo.owner as { login?: string; avatar_url?: string; html_url?: string } | null) || {};
    const licenseObj = repo.license as { spdx_id?: string } | null;

    return {
      id: toolId,
      full_name: fullName,
      name: String(repo.name || norm.repo),
      owner: {
        login: ownerObj.login || norm.owner,
        avatar_url: ownerObj.avatar_url || "",
        html_url: ownerObj.html_url || `https://github.com/${norm.owner}`,
      },
      html_url: String(repo.html_url || norm.normalized_url),
      description: String(repo.description || ""),
      stars: Number(repo.stargazers_count || 0),
      license: licenseObj?.spdx_id || "Unspecified",
      default_branch: String(repo.default_branch || "main"),
      latest_release: releaseTag || String(repo.default_branch || "main"),
      updated_at: String(repo.updated_at || ""),
      language,
      topics: topics.slice(0, 8),
      files: rootEntries,
      detected_manifests: files.filter((f) => MANIFEST_NAMES.has(f)),
      dependencies: deps,
      readme_excerpt: readmeText.slice(0, 3500),
      readme_install_commands: extractReadmeCommands(readmeText),
      install_methods: methods,
      supported_os: supportedOs,
      termux_compatibility: termuxReport,
      security_audit: {
        risk_level: riskLevel,
        untrusted_scripts: untrustedScripts,
        warnings,
      },
      warnings,
      installation_plan: {
        requires_confirmation: true,
        isolated_path: targetDir,
        selected_method: selectedMethod,
        steps,
        skipped_unsafe_steps: untrustedScripts.map((s) => s.file),
      },
    };
  }

  private detectEntrypoint(targetDir: string, name: string, manifests: string[]): string {
    if (manifests.includes("package.json") && fs.existsSync(path.join(targetDir, "package.json"))) {
      try {
        const pkg = JSON.parse(fs.readFileSync(path.join(targetDir, "package.json"), "utf-8")) as {
          bin?: string | Record<string, string>;
          main?: string;
        };
        if (typeof pkg.bin === "string") return pkg.bin;
        if (pkg.bin && typeof pkg.bin === "object") {
          const first = Object.values(pkg.bin)[0];
          if (first) return first;
        }
        if (typeof pkg.main === "string") return pkg.main;
      } catch {
        // ignore
      }
    }
    for (const candidate of [`${name}.py`, "main.py", "cli.py", "app.py", `${name.replace(/-/g, "_")}.py`]) {
      if (fs.existsSync(path.join(targetDir, candidate))) return candidate;
    }
    return "";
  }

  async installTool(params: { rawInput: string; confirmed: boolean; cloneReadonly?: boolean; installDeps?: boolean }) {
    if (!params.confirmed) {
      throw new Error("Explicit user confirmation of the installation plan is required before cloning or installing dependencies.");
    }
    const inspection = await this.inspectRepo(params.rawInput);
    const fullName = inspection.full_name;
    const toolId = inspection.id;
    const targetDir = path.resolve(this.toolsDir, toolId);
    if (!targetDir.startsWith(this.toolsDir + path.sep)) {
      throw new Error("Resolved path escapes isolated tools directory");
    }

    const installLog: string[] = [];
    let installMethod = "metadata_registry";
    let isolatedEnvPath = "";
    let status = "installed_unexecuted";

    const cloneReadonly = params.cloneReadonly !== false;
    const installDeps = params.installDeps !== false;

    if (cloneReadonly && commandExists("git")) {
      if (!fs.existsSync(targetDir)) {
        execFileSync("git", ["clone", "--depth", "1", `https://github.com/${fullName}.git`, targetDir], {
          timeout: 90000,
          stdio: "pipe",
        });
        installLog.push(`Cloned ${fullName} (--depth 1) into ${targetDir}`);
      } else {
        installLog.push(`Reused existing isolated clone at ${targetDir}`);
      }
      installMethod = "git_clone_source_only";

      const manifests = inspection.detected_manifests;
      if (installDeps && manifests.includes("package.json") && commandExists("npm")) {
        try {
          execFileSync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", "--omit=dev"], {
            cwd: targetDir,
            timeout: 120000,
            stdio: "pipe",
          });
          installMethod = "npm_isolated_ignore_scripts";
          isolatedEnvPath = path.join(targetDir, "node_modules");
          status = "installed_isolated";
          installLog.push("Installed Node.js dependencies with '--ignore-scripts --omit=dev'.");
        } catch (err) {
          installLog.push(`npm install failed: ${err instanceof Error ? err.message : String(err)}`);
        }
      } else if (installDeps && (manifests.includes("requirements.txt") || manifests.includes("pyproject.toml")) && commandExists("python3")) {
        const venvDir = path.join(targetDir, ".venv");
        const pipBin = path.join(venvDir, process.platform === "win32" ? "Scripts/pip.exe" : "bin/pip");
        try {
          execFileSync("python3", ["-m", "venv", venvDir], { timeout: 45000, stdio: "pipe" });
          isolatedEnvPath = venvDir;
          installLog.push(`Created isolated Python venv at ${venvDir}`);
        } catch {
          try {
            execFileSync("python3", ["-m", "venv", "--without-pip", venvDir], { timeout: 45000, stdio: "pipe" });
            isolatedEnvPath = venvDir;
            installLog.push(`Created venv (--without-pip) at ${venvDir}; pip/ensurepip is absent in host Python.`);
          } catch (venvErr) {
            installLog.push(`Python venv unavailable: ${venvErr instanceof Error ? venvErr.message : String(venvErr)}`);
          }
        }

        if (fs.existsSync(pipBin) && fs.existsSync(path.join(targetDir, "requirements.txt"))) {
          try {
            execFileSync(pipBin, ["install", "--no-input", "-r", "requirements.txt"], {
              cwd: targetDir,
              timeout: 180000,
              stdio: "pipe",
            });
            installMethod = "python_venv_isolated";
            status = "installed_isolated";
            installLog.push("Installed Python dependencies inside .venv.");
          } catch (pipErr) {
            installLog.push(`pip install failed: ${pipErr instanceof Error ? pipErr.message : String(pipErr)}`);
          }
        } else {
          installLog.push("Skipped pip dependency installation because pip is unavailable in this container environment.");
        }
      }
    }

    const entrypoint = fs.existsSync(targetDir) ? this.detectEntrypoint(targetDir, inspection.name, inspection.detected_manifests) : "";
    const now = new Date().toISOString();

    const record: StoreToolRecord = {
      id: toolId,
      name: inspection.name,
      full_name: fullName,
      source_url: inspection.html_url,
      version: inspection.latest_release,
      install_method: installMethod,
      install_path: fs.existsSync(targetDir) ? targetDir : "",
      isolated_env_path: isolatedEnvPath,
      os_compatibility: inspection.supported_os,
      license: inspection.license,
      language: inspection.language,
      status,
      entrypoint,
      manifests: inspection.detected_manifests,
      dependencies: inspection.dependencies,
      warnings: inspection.warnings,
      install_log: installLog,
      termux_compatibility: inspection.termux_compatibility,
      installed_at: now,
      updated_at: now,
    };

    this.tools.set(toolId, record);
    this.saveRegistry();
    return record;
  }

  listInstalled(): StoreToolRecord[] {
    return Array.from(this.tools.values());
  }

  launchTool(toolId: string, args: string[] = ["--help"]) {
    const tool = this.tools.get(toolId);
    if (!tool) throw new Error("Tool not found");
    if (!tool.install_path) throw new Error("Tool has no local cloned directory to launch.");

    const resolved = path.resolve(tool.install_path);
    if (!resolved.startsWith(this.toolsDir + path.sep) || !fs.existsSync(resolved)) {
      throw new Error("Invalid or missing isolated installation path");
    }

    const rawArgs = args.map((a) => String(a).trim()).filter(Boolean);
    const hasUnsafeArg = rawArgs.some(
      (a) => !SAFE_CLI_ARG_RE.test(a) || a.includes("..") || /[;&|`$()<>\\'"\r\n]/.test(a)
    );
    const safeArgs = rawArgs.length > 0 && !hasUnsafeArg ? rawArgs.slice(0, 10) : ["--help"];

    const entrypoint = (tool.entrypoint || "").trim();
    if (!entrypoint) {
      throw new Error("No safe CLI entrypoint detected in repository; inspect README to run manually.");
    }
    const epPath = path.resolve(resolved, entrypoint);
    if (!epPath.startsWith(resolved + path.sep) || !fs.existsSync(epPath)) {
      throw new Error(`Detected entrypoint '${entrypoint}' does not exist inside isolated path.`);
    }

    let bin = "";
    let cmdArgs: string[] = [];
    if (/\.(js|mjs|cjs)$/i.test(entrypoint) && commandExists("node")) {
      bin = "node";
      cmdArgs = [epPath, ...safeArgs];
    } else if (/\.py$/i.test(entrypoint)) {
      const venvPy = path.join(resolved, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
      bin = fs.existsSync(venvPy) ? venvPy : "python3";
      cmdArgs = [epPath, ...safeArgs];
    } else {
      throw new Error(`Unsupported runtime for entrypoint '${entrypoint}'; inspect source and run manually.`);
    }

    const t0 = Date.now();
    try {
      const stdout = execFileSync(bin, cmdArgs, { cwd: resolved, timeout: 12000, encoding: "utf-8" });
      return {
        tool_id: toolId,
        command: `${bin} ${cmdArgs.join(" ")}`,
        exit_code: 0,
        duration_ms: Date.now() - t0,
        stdout: String(stdout || "").slice(0, 8000),
        stderr: "",
      };
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: string; stderr?: string; message?: string };
      return {
        tool_id: toolId,
        command: `${bin} ${cmdArgs.join(" ")}`,
        exit_code: typeof e.status === "number" ? e.status : 1,
        duration_ms: Date.now() - t0,
        stdout: String(e.stdout || "").slice(0, 8000),
        stderr: String(e.stderr || e.message || "").slice(0, 4000),
      };
    }
  }

  updateTool(toolId: string): StoreToolRecord {
    const tool = this.tools.get(toolId);
    if (!tool) throw new Error("Tool not found");
    if (tool.install_path && fs.existsSync(path.join(tool.install_path, ".git")) && commandExists("git")) {
      execFileSync("git", ["-C", tool.install_path, "pull", "--ff-only"], { timeout: 45000, stdio: "pipe" });
      tool.install_log = [...tool.install_log, `Pulled latest commits at ${new Date().toISOString()}`];
    }
    tool.status = "updated";
    tool.updated_at = new Date().toISOString();
    this.tools.set(toolId, tool);
    this.saveRegistry();
    return tool;
  }

  removeTool(toolId: string): boolean {
    const tool = this.tools.get(toolId);
    if (!tool) return false;
    if (tool.install_path) {
      const resolved = path.resolve(tool.install_path);
      if (resolved.startsWith(this.toolsDir + path.sep) && fs.existsSync(resolved)) {
        fs.rmSync(resolved, { recursive: true, force: true });
      }
    }
    this.tools.delete(toolId);
    this.saveRegistry();
    return true;
  }
}
