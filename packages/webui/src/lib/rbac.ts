/**
 * The RBAC ladder's client half.
 *
 * The SERVER is the enforcement point (`require_authority` grades every
 * admin channel live): everything here only RENDERS what the server
 * already decided — the role dropdown's three tiers, the group-roster
 * badge, and the read-only posture an auditor sees. Nothing here gates
 * anything; a wrong computation can at worst draw a wrong badge, never
 * open a door.
 *
 * The wire vocabulary mirrors `ayane_proto` verbatim (lowercase
 * snake_case on every field), and the ladder's one non-obvious rule is
 * the server's too: ADMIN is never group-grantable — groups lift a
 * member up to read-only at most, so "who may administer" stays
 * answerable from the account's own role.
 */

export type AccountRole = "user" | "auditor" | "admin";

/** A configured group's grant — deliberately two tiers, never `admin`. */
export type GroupGrant = "user" | "auditor";

/** The authority a session holds: the role lifted by group grants. */
export type Authority = "user" | "auditor" | "admin";

export interface RbacGroupView {
  id: string;
  name: string;
  grant: GroupGrant;
  members: string[];
}

/** A group row as the admin-state reply carries it. */
export interface AccountRowView {
  id: string;
  role?: AccountRole;
  /** The legacy mirror the server still writes alongside the role. */
  admin?: boolean;
}

const RANK: Record<Authority, number> = { user: 0, auditor: 1, admin: 2 };

function authorityRank(value: AccountRole | GroupGrant | Authority): number {
  return RANK[value as Authority] ?? 0;
}

/** The authority the account's own role names. */
export function roleOf(account: AccountRowView): AccountRole {
  if (account.role) return account.role;
  // A reply that predates the role field (an old panel against a new
  // server never happens — both ship together — but a snapshot captured
  // mid-roll might): the legacy mirror folds exactly as the server does.
  return account.admin ? "admin" : "user";
}

/** The account's effective authority: the role, lifted by every group
 *  that carries it. Groups grant at most the read-only tier. */
export function authorityOf(account: AccountRowView, groups: RbacGroupView[]): Authority {
  let level: Authority = roleOf(account);
  for (const group of groups) {
    if (!group.members.includes(account.id)) continue;
    if (authorityRank(group.grant as Authority) > authorityRank(level)) {
      level = group.grant as Authority;
    }
  }
  return level;
}

/** The groups the account belongs to. */
export function groupsOf(accountId: string, groups: RbacGroupView[]): RbacGroupView[] {
  return groups.filter((group) => group.members.includes(accountId));
}

/** Whether any group grants the account MORE than its own role does —
 *  the "via group" badge's condition (the role dropdown stays the role;
 *  the badge says the effective authority is higher). */
export function isGroupUplifted(account: AccountRowView, groups: RbacGroupView[]): boolean {
  return authorityRank(authorityOf(account, groups)) > authorityRank(roleOf(account));
}
