import { pool } from "./tenant-db.ts";

type RoleFacts = { superuser: boolean; bypass_rls: boolean; owns_tables: boolean };

/**
 * Stage 4a, F5: what the connected role is, from the system catalogue. A role counts with every
 * role it inherits from or can switch to with SET ROLE, because PostgreSQL treats a member of a
 * table's owner as its owner.
 */
export const ROLE_FACTS_SQL = `
  SELECT bool_or(rolsuper) AS superuser, bool_or(rolbypassrls) AS bypass_rls,
         EXISTS (SELECT 1 FROM pg_class
                  WHERE relkind IN ('r', 'p') AND pg_has_role(current_user, relowner, 'USAGE, SET')) AS owns_tables
    FROM pg_roles WHERE pg_has_role(current_user, oid, 'USAGE, SET')`;

/** Why a role could get round row level security. Empty when it is safe to run the service as. */
export const roleProblems = (r: RoleFacts): string[] => [
  ...(r.superuser ? ["is a superuser"] : []),
  ...(r.bypass_rls ? ["can bypass row level security"] : []),
  ...(r.owns_tables ? ["owns tables"] : []),
];

/** The check of the service's own role (DATABASE_URL), at startup. */
export async function runtimeRoleProblems(): Promise<string[]> {
  const { rows: [r] } = await pool.query<RoleFacts>(ROLE_FACTS_SQL);
  return roleProblems(r); // one row: an aggregate without GROUP BY
}
