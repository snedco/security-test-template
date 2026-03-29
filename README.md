# Security Test Template

Drop-in security and auth regression tests for web applications. Works with any Node.js/TypeScript project.

## What It Tests

### Auth Guard Tests (`tests/api/auth-guard.test.ts`)
- Verifies every API route checks authentication before processing requests
- Maintains an explicit allowlist for intentionally public routes
- Catches new unprotected routes before they ship

### Security Regression Tests (`tests/security/secrets-scan.test.ts`)
- **Secret scanning** — 22 patterns: API keys, connection strings, private keys, cloud credentials
- **Environment safety** — `.env` in gitignore, `.env.example` has no real values
- **Client-side exposure** — No `NEXT_PUBLIC_` vars with secrets, no client components importing server modules
- **CI/CD security** — Catches hardcoded secrets in GitHub Actions workflows
- **Security headers** — Verifies required headers in config
- **Password hash exposure** — Ensures API routes don't return password hashes

## Quick Start

### 1. Install dependencies

```bash
npm install --save-dev jest ts-jest @types/jest
```

### 2. Copy test files

Copy the `tests/` directory and `jest.config.ts` into your project root.

### 3. Customize for your project

Edit these files to match your project:

- `tests/api/auth-guard.test.ts`:
  - Update `PUBLIC_ROUTES` with your intentionally unauthenticated endpoints
  - Update `AUTH_PATTERNS` if your auth check looks different
  - Update `AUTH_WRAPPER_PATTERNS` if you use helper functions like `requireAdmin()`

- `tests/security/secrets-scan.test.ts`:
  - Add project-specific secret patterns to `SECRET_PATTERNS`
  - Update `EXCLUDED_PATHS` for your project structure
  - Update `serverOnlyModules` list for your server-side imports
  - Update the security headers list for your framework

### 4. Add test script to package.json

```json
{
  "scripts": {
    "test": "jest --verbose",
    "test:security": "jest --verbose tests/security",
    "test:api": "jest --verbose tests/api"
  }
}
```

### 5. Add to CI/CD pipeline

Add a test step that runs before deploy. Example for GitHub Actions:

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
          cache: 'npm'
      - run: npm ci
      - run: npm test

  deploy:
    needs: test
    # ... your deploy steps
```

## Supported Frameworks

Designed for **Next.js App Router** but adaptable to any Node.js project:

- **Next.js** (App Router or Pages Router)
- **Express / Fastify / Koa** — update the auth pattern detection
- **Any Node.js API** — the secret scanning and env safety tests are framework-agnostic

## Adding New Secret Patterns

Add to the `SECRET_PATTERNS` array in `tests/security/secrets-scan.test.ts`:

```typescript
{ name: "My Service Key", pattern: /myservice_[a-zA-Z0-9]{32}/, severity: "CRITICAL" },
```

## License

MIT
