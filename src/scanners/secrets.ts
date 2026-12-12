import { isEnvExampleFile, isEnvFile, lineOf, lineText } from "../utils/code.js";
import { isGitIgnored } from "../utils/files.js";
import { maskSecretInLine } from "../utils/sanitizer.js";
import { SECRET_PATTERNS } from "../utils/secretPatterns.js";
import { createFinding } from "./finding.js";
import type { Finding, ScanContext, Scanner } from "./types.js";

const MAX_PER_FILE_PER_RULE = 20;
/** Placeholder-heavy files (docs, fixtures) can hold thousands of key-shaped strings. */
const MAX_CANDIDATES_PER_FILE_PER_RULE = 200;

export const secretsScanner: Scanner = {
  name: "secrets",
  scan(ctx: ScanContext): Finding[] {
    const findings: Finding[] = [];

    for (const file of ctx.files) {
      const envFile = isEnvFile(file.relPath);
      const exampleFile = envFile && isEnvExampleFile(file.relPath);
      const ignored = envFile && !exampleFile ? isGitIgnored(ctx.root, file.relPath) : false;

      if (envFile && !exampleFile && !ignored) {
        findings.push(
          createFinding({
            ruleId: "secrets/env-not-gitignored",
            severity: "HIGH",
            category: "secrets",
            file: file.relPath,
            line: 0,
            message: `${file.relPath} is not covered by .gitignore — its secrets will be committed with the next \`git add .\`.`,
            remediationHint:
              "Add `.env*` (and `!.env.example`) to .gitignore. If the file was already committed, run `git rm --cached` on it and rotate every key it contains.",
            maskedSnippet: "",
          }),
        );
      }

      // A git-ignored local .env holding real keys is normal practice — don't flag its contents.
      if (ignored) continue;
      // Same for any other git-ignored key file (service-account JSON, .pem): checked lazily, only when a key is found.
      let fileIgnored: boolean | undefined = envFile ? false : undefined;

      for (const pattern of SECRET_PATTERNS) {
        if (fileIgnored === true) break;
        let count = 0;
        let candidates = 0;
        for (const m of pattern.find(file.content)) {
          if (++candidates > MAX_CANDIDATES_PER_FILE_PER_RULE) break;
          const secret = m.value;
          if (pattern.validate && !pattern.validate(secret)) continue;
          fileIgnored ??= isGitIgnored(ctx.root, file.relPath);
          if (fileIgnored) break;
          if (++count > MAX_PER_FILE_PER_RULE) break;
          const line = lineOf(file, m.index);
          const where = exampleFile
            ? " in an example env file (examples must only contain placeholders)"
            : envFile
              ? " in an env file that is not git-ignored"
              : " hardcoded in source";
          findings.push(
            createFinding({
              ruleId: pattern.ruleId,
              severity: pattern.severity,
              category: "secrets",
              file: file.relPath,
              line,
              message: `${pattern.name}${where}.`,
              remediationHint: pattern.remediation,
              maskedSnippet:
                pattern.ruleId === "secrets/private-key"
                  ? "-----BEGIN PRIVATE KEY-----[REDACTED]"
                  : maskSecretInLine(lineText(file, line), secret),
              key: `${m.index}`,
            }),
          );
        }
      }
    }
    return findings;
  },
};
