/**
 * Security Regression Tests
 *
 * Scans the codebase for exposed secrets, tokens, and sensitive data
 * that should never appear in source code. These tests run in CI
 * before every deploy to prevent security regressions.
 */

import * as fs from "fs";
import * as path from "path";

const ROOT_DIR = path.join(__dirname, "../..");
const SRC_DIR = path.join(ROOT_DIR, "src");

// Patterns that indicate hardcoded secrets
const SECRET_PATTERNS: Array<{ name: string; pattern: RegExp; severity: string }> = [
  // API Keys
  { name: "Anthropic API Key", pattern: /sk-ant-[a-zA-Z0-9_-]{20,}/, severity: "CRITICAL" },
  { name: "OpenAI API Key", pattern: /sk-[a-zA-Z0-9]{20,}/, severity: "CRITICAL" },
  { name: "AWS Access Key", pattern: /AKIA[0-9A-Z]{16}/, severity: "CRITICAL" },
  { name: "Google API Key", pattern: /AIza[0-9A-Za-z_-]{35}/, severity: "CRITICAL" },
  { name: "GitHub Token", pattern: /ghp_[0-9a-zA-Z]{36}/, severity: "CRITICAL" },
  { name: "GitHub OAuth", pattern: /gho_[0-9a-zA-Z]{36}/, severity: "CRITICAL" },
  { name: "GitLab Token", pattern: /glpat-[0-9a-zA-Z_-]{20}/, severity: "CRITICAL" },
  { name: "Slack Token", pattern: /xox[bpors]-[0-9a-zA-Z-]{10,}/, severity: "CRITICAL" },
  { name: "Stripe Secret Key", pattern: /sk_live_[0-9a-zA-Z]{24,}/, severity: "CRITICAL" },
  { name: "Stripe Publishable", pattern: /pk_live_[0-9a-zA-Z]{24,}/, severity: "HIGH" },
  { name: "SendGrid API Key", pattern: /SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}/, severity: "CRITICAL" },
  { name: "Twilio Account SID", pattern: /AC[0-9a-fA-F]{32}/, severity: "HIGH" },
  { name: "Resend API Key", pattern: /re_[0-9a-zA-Z]{20,}/, severity: "CRITICAL" },

  // Connection strings with credentials
  { name: "PostgreSQL URL", pattern: /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^\s]+/, severity: "CRITICAL" },
  { name: "MongoDB URL", pattern: /mongodb(?:\+srv)?:\/\/[^:\s]+:[^@\s]+@[^\s]+/, severity: "CRITICAL" },
  { name: "Redis URL", pattern: /redis:\/\/[^:\s]+:[^@\s]+@[^\s]+/, severity: "CRITICAL" },
  { name: "MySQL URL", pattern: /mysql:\/\/[^:\s]+:[^@\s]+@[^\s]+/, severity: "CRITICAL" },

  // Private keys
  { name: "RSA Private Key", pattern: /-----BEGIN RSA PRIVATE KEY-----/, severity: "CRITICAL" },
  { name: "EC Private Key", pattern: /-----BEGIN EC PRIVATE KEY-----/, severity: "CRITICAL" },
  { name: "Private Key (generic)", pattern: /-----BEGIN PRIVATE KEY-----/, severity: "CRITICAL" },

  // Azure-specific
  { name: "Azure Connection String", pattern: /DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;]+/, severity: "CRITICAL" },
  { name: "Azure SAS Token", pattern: /[?&]sig=[a-zA-Z0-9%/+=]{20,}/, severity: "HIGH" },
];

// Files and patterns to exclude from scanning
const EXCLUDED_PATHS = [
  "node_modules",
  ".next",
  ".git",
  "package-lock.json",
  "tests/security", // Test files contain the patterns as regex — exclude from scanning
  "tests\\security", // Windows path variant
  ".env.example",
  "tsconfig.tsbuildinfo",
];

// Extensions to scan
const SCANNABLE_EXTENSIONS = [
  ".ts", ".tsx", ".js", ".jsx", ".json", ".yml", ".yaml",
  ".md", ".env.example", ".sh", ".css", ".html", ".mjs", ".cjs",
];

/**
 * Recursively collect all scannable files
 */
function collectFiles(dir: string): string[] {
  const results: string[] = [];
  let entries: fs.Dirent[];

  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return results;
  }

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    const relativePath = path.relative(ROOT_DIR, fullPath);

    if (EXCLUDED_PATHS.some((exc) => relativePath.startsWith(exc) || relativePath.includes(exc))) {
      continue;
    }

    if (entry.isDirectory()) {
      results.push(...collectFiles(fullPath));
    } else if (SCANNABLE_EXTENSIONS.some((ext) => entry.name.endsWith(ext))) {
      results.push(fullPath);
    }
  }

  return results;
}

describe("Secret Scanning", () => {
  const files = collectFiles(ROOT_DIR);

  it("should find source files to scan", () => {
    expect(files.length).toBeGreaterThan(10);
  });

  for (const secretDef of SECRET_PATTERNS) {
    it(`no hardcoded ${secretDef.name} (${secretDef.severity})`, () => {
      const violations: string[] = [];

      for (const file of files) {
        const content = fs.readFileSync(file, "utf-8");
        const lines = content.split("\n");

        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];

          // Skip lines that reference env vars (these are safe)
          if (line.includes("process.env.")) continue;
          // Skip import/require lines
          if (line.match(/^\s*(import|require|from)\s/)) continue;
          // Skip comments that describe the pattern
          if (line.match(/^\s*(\/\/|\/\*|\*|#)/)) continue;

          if (secretDef.pattern.test(line)) {
            const relativePath = path.relative(ROOT_DIR, file);
            violations.push(`  ${relativePath}:${i + 1}: ${line.trim().substring(0, 100)}`);
          }
        }
      }

      if (violations.length > 0) {
        throw new Error(
          `[${secretDef.severity}] Found hardcoded ${secretDef.name}:\n` +
          violations.join("\n") +
          `\n\nMove these to environment variables and use process.env.VARIABLE_NAME`
        );
      }
    });
  }
});

describe("Environment Variable Safety", () => {
  it(".env is in .gitignore", () => {
    const gitignore = fs.readFileSync(path.join(ROOT_DIR, ".gitignore"), "utf-8");
    expect(gitignore).toContain(".env");
  });

  it(".env.local is in .gitignore", () => {
    const gitignore = fs.readFileSync(path.join(ROOT_DIR, ".gitignore"), "utf-8");
    expect(gitignore).toContain(".env.local");
  });

  it(".env.example contains no real secret values", () => {
    const envExample = fs.readFileSync(path.join(ROOT_DIR, ".env.example"), "utf-8");
    const lines = envExample.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith("#")) continue;

      const [key, ...valueParts] = line.split("=");
      const value = valueParts.join("=").replace(/^["']|["']$/g, "");

      // Values that are clearly placeholders are fine
      const isPlaceholder =
        value === "" ||
        value.startsWith("file:") ||
        value.startsWith("http://localhost") ||
        value.startsWith("https://login.") ||
        value === "your-value-here" ||
        value === "xxx";

      if (!isPlaceholder && key) {
        // Check if it looks like a real secret
        for (const secretDef of SECRET_PATTERNS) {
          if (secretDef.pattern.test(value)) {
            throw new Error(
              `.env.example line ${i + 1}: ${key} contains what looks like a real ${secretDef.name}. ` +
              `Replace with an empty string or placeholder.`
            );
          }
        }
      }
    }
  });

  it("no .env files are committed (except .env.example)", () => {
    const rootFiles = fs.readdirSync(ROOT_DIR);
    const envFiles = rootFiles.filter(
      (f) => f.startsWith(".env") && f !== ".env.example" && !f.endsWith(".example")
    );

    expect(envFiles).toEqual([]);
  });
});

describe("Client-Side Token Exposure", () => {
  it("no NEXT_PUBLIC_ env vars contain secret keywords", () => {
    // Scan all source files for NEXT_PUBLIC_ variables that might leak secrets
    const dangerousPublicVars = [
      "NEXT_PUBLIC_API_KEY",
      "NEXT_PUBLIC_SECRET",
      "NEXT_PUBLIC_TOKEN",
      "NEXT_PUBLIC_PASSWORD",
      "NEXT_PUBLIC_DATABASE",
      "NEXT_PUBLIC_PRIVATE",
    ];

    const srcFiles = collectFiles(SRC_DIR);
    const violations: string[] = [];

    for (const file of srcFiles) {
      const content = fs.readFileSync(file, "utf-8");
      for (const dangerousVar of dangerousPublicVars) {
        if (content.includes(dangerousVar)) {
          const relativePath = path.relative(ROOT_DIR, file);
          violations.push(`  ${relativePath}: references ${dangerousVar}`);
        }
      }
    }

    if (violations.length > 0) {
      throw new Error(
        `NEXT_PUBLIC_ variables should never contain secrets:\n` +
        violations.join("\n") +
        `\n\nNEXT_PUBLIC_ vars are bundled into client-side JavaScript and visible to anyone.`
      );
    }
  });

  it("'use client' components do not import server-only modules", () => {
    const srcFiles = collectFiles(SRC_DIR).filter((f) => f.endsWith(".tsx") || f.endsWith(".ts"));
    const serverOnlyModules = ["@/lib/prisma", "@/lib/auth", "@/lib/graph-service", "@/lib/audit"];
    const violations: string[] = [];

    for (const file of srcFiles) {
      const content = fs.readFileSync(file, "utf-8");

      // Check if this is a client component
      const isClientComponent = /^['"]use client['"];?\s*$/m.test(content);
      if (!isClientComponent) continue;

      for (const serverModule of serverOnlyModules) {
        // Type-only imports are erased at compile time — they're safe
        const hasValueImport =
          (content.includes(`from "${serverModule}"`) || content.includes(`from '${serverModule}'`)) &&
          !new RegExp(`import\\s+type\\s+\\{[^}]*\\}\\s+from\\s+["']${serverModule.replace("/", "\\/")}["']`).test(content);

        if (hasValueImport) {
          const relativePath = path.relative(ROOT_DIR, file);
          violations.push(`  ${relativePath}: 'use client' component imports ${serverModule}`);
        }
      }
    }

    if (violations.length > 0) {
      throw new Error(
        `Client components must not import server-only modules:\n` +
        violations.join("\n") +
        `\n\nThese modules contain database connections, auth secrets, or internal API logic ` +
        `that would be exposed in the browser bundle.`
      );
    }
  });
});

describe("GitHub Actions Workflow Security", () => {
  const workflowDir = path.join(ROOT_DIR, ".github/workflows");

  it("no hardcoded secrets in workflow files", () => {
    let workflowFiles: string[];
    try {
      workflowFiles = fs.readdirSync(workflowDir).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));
    } catch {
      return; // No workflows directory
    }

    const violations: string[] = [];

    for (const file of workflowFiles) {
      const content = fs.readFileSync(path.join(workflowDir, file), "utf-8");
      const lines = content.split("\n");

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];

        // Skip lines that use ${{ secrets.* }}
        if (line.includes("${{ secrets.")) continue;
        // Skip comments
        if (line.trim().startsWith("#")) continue;

        // Check for patterns that look like hardcoded secrets in key=value assignments
        // Match: KEY="value" where KEY contains sensitive words
        const sensitiveKeyPattern = /(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[=:]\s*["']?([^"'\s$]{10,})/i;
        const match = sensitiveKeyPattern.exec(line);

        if (match) {
          const value = match[1];
          // Skip if value is a GitHub expression or env reference
          if (value.startsWith("${{") || value.startsWith("$")) continue;

          violations.push(`  ${file}:${i + 1}: ${line.trim().substring(0, 120)}`);
        }
      }
    }

    if (violations.length > 0) {
      throw new Error(
        `Found hardcoded secrets in GitHub Actions workflows:\n` +
        violations.join("\n") +
        `\n\nMove these to GitHub Secrets and reference them as $\{{ secrets.NAME }}`
      );
    }
  });

  it("third-party actions should use SHA pins (not just tags)", () => {
    let workflowFiles: string[];
    try {
      workflowFiles = fs.readdirSync(workflowDir).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));
    } catch {
      return;
    }

    const trustedOrgs = ["actions/", "azure/", "github/"];
    const warnings: string[] = [];

    for (const file of workflowFiles) {
      const content = fs.readFileSync(path.join(workflowDir, file), "utf-8");
      const lines = content.split("\n");

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        const usesMatch = line.match(/uses:\s*([^\s]+)/);
        if (!usesMatch) continue;

        const action = usesMatch[1];
        // Skip trusted first-party actions
        if (trustedOrgs.some((org) => action.startsWith(org))) continue;
        // Check if pinned to SHA (40-char hex)
        if (action.match(/@[0-9a-f]{40}/)) continue;

        warnings.push(`  ${file}:${i + 1}: ${action} — pin to SHA for supply chain safety`);
      }
    }

    // This is a warning, not a hard fail — log but don't block
    if (warnings.length > 0) {
      console.warn(
        `[ADVISORY] Third-party GitHub Actions not pinned to SHA:\n` +
        warnings.join("\n")
      );
    }
  });
});

describe("Security Headers", () => {
  it("next.config.ts sets required security headers", () => {
    const configPath = path.join(ROOT_DIR, "next.config.ts");
    const content = fs.readFileSync(configPath, "utf-8");

    const requiredHeaders = [
      "X-Content-Type-Options",
      "X-Frame-Options",
      "Referrer-Policy",
      "Strict-Transport-Security",
      "Permissions-Policy",
    ];

    for (const header of requiredHeaders) {
      expect(content).toContain(header);
    }
  });
});

describe("Sensitive Data in API Responses", () => {
  it("API routes do not return password hashes", () => {
    const apiDir = path.join(SRC_DIR, "app/api");
    const apiFiles = collectFiles(apiDir);
    const violations: string[] = [];

    for (const file of apiFiles) {
      const content = fs.readFileSync(file, "utf-8");

      // Check for Prisma selects that include passwordHash
      if (content.includes("passwordHash: true") || content.includes("select: { passwordHash")) {
        const relativePath = path.relative(ROOT_DIR, file);
        violations.push(`  ${relativePath}: selects passwordHash from database`);
      }

      // Check for returning full user objects without select
      const fullUserPattern = /prisma\.user\.find(?:Many|Unique|First)\s*\(\s*\{[^}]*(?!\bselect\b)[^}]*\}\s*\)/s;
      if (fullUserPattern.test(content)) {
        // This is a weaker check — Prisma without select returns all fields including passwordHash
        const relativePath = path.relative(ROOT_DIR, file);
        // Only flag if the file doesn't use select at all for user queries
        if (!content.includes("select:") && content.includes("prisma.user.find")) {
          violations.push(`  ${relativePath}: queries User without select (may expose passwordHash)`);
        }
      }
    }

    if (violations.length > 0) {
      throw new Error(
        `API routes may expose password hashes:\n` +
        violations.join("\n") +
        `\n\nAlways use select: { ... } when querying Users to exclude passwordHash.`
      );
    }
  });
});
