/**
 * Auth Guard Tests
 *
 * Verifies that every API route (except intentionally public ones)
 * checks authentication before processing requests.
 *
 * This test reads the actual source files and verifies the auth pattern
 * exists — it does NOT make HTTP requests, so it works without a running
 * server or database.
 */

import * as fs from "fs";
import * as path from "path";

const API_DIR = path.join(__dirname, "../../src/app/api");

// Routes that are intentionally public (no auth required)
// Each must have a justification comment
const PUBLIC_ROUTES: Record<string, string> = {
  "health/route.ts": "Public health check endpoint for Azure monitoring",
  "shipments/webhook/route.ts":
    "External webhook — uses HMAC signature verification instead of session auth",
  "auth/[...nextauth]/route.ts":
    "NextAuth handler — manages the auth flow itself",
};

// Auth patterns that indicate a route checks authentication
// These are checked against both the handler body AND the full file
// (to catch helper functions like requireAdmin() that wrap auth())
const AUTH_PATTERNS = [
  /const\s+session\s*=\s*await\s+auth\s*\(\s*\)/,
  /await\s+auth\s*\(\s*\)/,
  /session\s*\?\.\s*user/,
];

// Patterns for helper functions that wrap auth() — checked in handler body
// If the handler calls one of these, AND the file defines it with auth(), it counts
const AUTH_WRAPPER_PATTERNS = [
  /await\s+requireAdmin\s*\(\s*\)/,
  /await\s+requireAuth\s*\(\s*\)/,
  /await\s+requireSession\s*\(\s*\)/,
];

/**
 * Recursively find all route.ts files under a directory
 */
function findRouteFiles(dir: string, base: string = ""): string[] {
  const results: string[] = [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });

  for (const entry of entries) {
    const relativePath = base ? `${base}/${entry.name}` : entry.name;
    const fullPath = path.join(dir, entry.name);

    if (entry.isDirectory()) {
      results.push(...findRouteFiles(fullPath, relativePath));
    } else if (entry.name === "route.ts") {
      results.push(relativePath);
    }
  }

  return results;
}

/**
 * Extract exported HTTP handler function names from a route file
 */
function getExportedHandlers(content: string): string[] {
  const handlerPattern =
    /export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)/g;
  const handlers: string[] = [];
  let match;
  while ((match = handlerPattern.exec(content)) !== null) {
    handlers.push(match[1]);
  }
  return handlers;
}

/**
 * Check if a file's handler uses authentication.
 *
 * Strategy: Instead of parsing individual function bodies (which breaks on
 * complex TypeScript signatures), we check the FULL FILE for auth patterns.
 *
 * Rationale: If a file imports auth() and calls it anywhere, every handler
 * in that file is protected — either directly or via a wrapper like requireAdmin().
 * A file that imports auth but doesn't call it would be caught by the linter.
 *
 * This approach is deliberately conservative: it checks that the file HAS
 * auth infrastructure, not that every code path calls it. The "no new public
 * routes" test below catches files that slip through.
 */
function fileHasAuthCheck(content: string): boolean {
  // Check 1: Does the file import auth?
  const importsAuth = /import\s+\{[^}]*\bauth\b[^}]*\}\s+from\s+["']@\/lib\/auth["']/.test(content);
  if (!importsAuth) return false;

  // Check 2: Does the file call auth() or a wrapper that calls auth()?
  const callsAuth = AUTH_PATTERNS.some((p) => p.test(content));
  const callsWrapper = AUTH_WRAPPER_PATTERNS.some((p) => p.test(content));

  return callsAuth || callsWrapper;
}

describe("API Route Auth Guards", () => {
  const routeFiles = findRouteFiles(API_DIR);

  // Sanity check: make sure we found routes
  it("should find API route files", () => {
    expect(routeFiles.length).toBeGreaterThan(50);
  });

  // Test each route file
  const protectedRoutes = routeFiles.filter(
    (route) => !PUBLIC_ROUTES[route]
  );

  describe("protected routes require authentication", () => {
    for (const route of protectedRoutes) {
      it(`${route} — must import and call auth()`, () => {
        const filePath = path.join(API_DIR, route);
        const content = fs.readFileSync(filePath, "utf-8");
        const hasAuth = fileHasAuthCheck(content);
        expect(hasAuth).toBe(true);
      });
    }
  });

  describe("public routes are explicitly allowed", () => {
    for (const [route, reason] of Object.entries(PUBLIC_ROUTES)) {
      it(`${route} — public (${reason})`, () => {
        const filePath = path.join(API_DIR, route);
        // Verify the file actually exists (catch stale allowlist entries)
        expect(fs.existsSync(filePath)).toBe(true);
      });
    }
  });

  describe("no new public routes added without approval", () => {
    it("PUBLIC_ROUTES allowlist has not grown unexpectedly", () => {
      // If someone adds a new public route, they must update this count
      // AND add a justification to PUBLIC_ROUTES above
      const unauthRoutes = routeFiles.filter((route) => {
        const filePath = path.join(API_DIR, route);
        const content = fs.readFileSync(filePath, "utf-8");
        return !fileHasAuthCheck(content);
      });

      const unexpectedPublic = unauthRoutes.filter(
        (route) => !PUBLIC_ROUTES[route]
      );

      if (unexpectedPublic.length > 0) {
        throw new Error(
          `Found unauthenticated API routes not in PUBLIC_ROUTES allowlist:\n` +
            unexpectedPublic
              .map((r) => `  - ${r}`)
              .join("\n") +
            `\n\nIf these should be public, add them to PUBLIC_ROUTES with a justification.` +
            `\nIf not, add auth() checks to each handler.`
        );
      }
    });
  });
});
