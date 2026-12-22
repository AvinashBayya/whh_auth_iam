// The gate on OSV-Scanner's JSON report (Stage 4a, Phase 0 item 4). An advisory rated High or
// Critical (CVSS 7.0 or more) fails, and so does one with no rating, which cannot be shown to be
// lower. The others are listed and pass. Usage: node scripts/osv-gate.mjs osv.json
import { readFileSync } from "node:fs";

const report = JSON.parse(readFileSync(process.argv[2], "utf8"));
let failed = 0;
for (const result of report.results ?? []) {
  for (const p of result.packages ?? []) {
    for (const group of p.groups ?? []) {
      const score = Number.parseFloat(group.max_severity);
      const line = `${p.package.name}@${p.package.version}: ${group.ids.join(", ")} (CVSS ${group.max_severity || "not rated"})`;
      if (score < 7) console.log(`below High: ${line}`);
      else { failed++; console.error(`FAIL: ${line}`); }
    }
  }
}
console.log(failed ? `OSV: ${failed} advisories High, Critical or not rated` : "OSV: nothing High or Critical");
process.exit(failed ? 1 : 0);
