import { describe, expect, it } from "vitest";

import {
  authorityOf,
  groupsOf,
  isGroupUplifted,
  roleOf,
  type AccountRowView,
  type RbacGroupView,
} from "./rbac";

const account = (
  overrides: Partial<Pick<AccountRowView, "id" | "role" | "admin">> = {},
): AccountRowView => ({
  id: overrides.id ?? "a-1",
  role: overrides.role,
  admin: overrides.admin,
});

const group = (
  id: string,
  grant: "user" | "auditor",
  members: string[],
): RbacGroupView => ({ id, name: id, grant, members });

describe("roleOf folds the account's own baseline", () => {
  it("reads the role field verbatim", () => {
    expect(roleOf(account({ role: "auditor" }))).toBe("auditor");
    expect(roleOf(account({ role: "admin" }))).toBe("admin");
    expect(roleOf(account({ role: "user" }))).toBe("user");
  });

  it("folds the legacy mirror when the role field is absent", () => {
    expect(roleOf(account({ admin: true }))).toBe("admin");
    expect(roleOf(account({ admin: false }))).toBe("user");
  });
});

describe("authorityOf lifts by the best carrying group", () => {
  it("a plain user with an auditor group reads, but cannot write", () => {
    const groups = [group("g1", "auditor", ["a-1"])];
    expect(authorityOf(account(), groups)).toBe("auditor");
  });

  it("the best grant wins when several groups carry the account", () => {
    const groups = [group("g-label", "user", ["a-1"]), group("g-audit", "auditor", ["a-1"])];
    expect(authorityOf(account(), groups)).toBe("auditor");
  });

  it("an auditor role is never pulled DOWN by a label-only group", () => {
    const groups = [group("g-label", "user", ["a-1"])];
    expect(authorityOf(account({ role: "auditor" }), groups)).toBe("auditor");
  });

  it("an admin role stays admin (groups never go above read-only)", () => {
    const groups = [group("g-audit", "auditor", ["a-1"])];
    expect(authorityOf(account({ role: "admin" }), groups)).toBe("admin");
  });

  it("groups the account does not belong to lift nothing", () => {
    const groups = [group("g-audit", "auditor", ["someone-else"])];
    expect(authorityOf(account(), groups)).toBe("user");
  });
});

describe("isGroupUplifted marks exactly the group-raised accounts", () => {
  it("a label-only membership is not an uplift", () => {
    expect(isGroupUplifted(account(), [group("g-label", "user", ["a-1"])])).toBe(false);
  });

  it("an auditor grant over a plain role is", () => {
    expect(isGroupUplifted(account(), [group("g-audit", "auditor", ["a-1"])])).toBe(true);
  });

  it("an own auditor role with a matching group is not (the badge would be noise)", () => {
    expect(isGroupUplifted(account({ role: "auditor" }), [group("g-audit", "auditor", ["a-1"])]))
      .toBe(false);
  });
});

describe("groupsOf names the account's memberships", () => {
  it("lists only the carrying groups", () => {
    const groups = [
      group("g1", "user", ["a-1"]),
      group("g2", "auditor", ["a-2"]),
      group("g3", "auditor", ["a-1", "a-2"]),
    ];
    expect(groupsOf("a-1", groups).map((g) => g.id)).toEqual(["g1", "g3"]);
  });
});
