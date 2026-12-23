// Code rules (Stage 4a, Phase 0 item 4): typescript-eslint's strict type-checked rules over every
// TypeScript file the type check covers, and its strict rules without type information over the
// scripts. No rule is turned off for the whole project. A rule may be turned off for one line
// only, by name, with the reason after " -- " (the local rule below refuses anything else).
import tseslint from "typescript-eslint";

/** Every eslint-disable comment names its rules, applies to one line, and says why. */
const disableNeedsReason = {
  meta: { type: "problem", schema: [], messages: {
    blanket: "Turn a rule off for one line only (eslint-disable-line or eslint-disable-next-line).",
    unnamed: "Name the rule that is turned off.",
    reason: "Say why the rule is turned off, after \" -- \".",
  } },
  create(context) {
    return {
      Program() {
        for (const comment of context.sourceCode.getAllComments()) {
          const m = /^\s*eslint-disable(-line|-next-line)?\b(.*)$/s.exec(comment.value);
          if (!m) continue;
          const [rules, reason] = m[2].split(/\s--\s/, 2);
          if (!m[1]) context.report({ loc: comment.loc, messageId: "blanket" });
          else if (!rules?.trim()) context.report({ loc: comment.loc, messageId: "unnamed" });
          else if (!reason?.trim()) context.report({ loc: comment.loc, messageId: "reason" });
        }
      },
    };
  },
};

export default tseslint.config(
  { ignores: ["node_modules/**", "coverage/**"] },
  {
    linterOptions: { reportUnusedDisableDirectives: "error" },
    plugins: { local: { rules: { "disable-needs-reason": disableNeedsReason } } },
    rules: { "local/disable-needs-reason": "error" },
  },
  {
    files: ["apps/**/*.ts", "packages/**/*.ts", "examples/**/*.ts"],
    extends: [tseslint.configs.strictTypeChecked],
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },
  },
  {
    // Test files (the owner's approval 7, Stage 4a): node:test's test(), describe() and their hooks
    // need not be awaited, because the runner waits for them. Nothing else may float.
    files: ["apps/*/tests/**/*.ts", "packages/*/tests/**/*.ts"],
    rules: {
      "@typescript-eslint/no-floating-promises": ["error", {
        allowForKnownSafeCalls: [{ from: "package", package: "node:test", name: ["test", "describe", "before", "after", "beforeEach", "afterEach"] }],
      }],
    },
  },
  {
    files: ["**/*.mjs"],
    extends: [tseslint.configs.strict],
  },
);
