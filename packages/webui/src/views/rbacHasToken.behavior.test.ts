import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import path from "node:path";

/** The MCP rotate-vs-mint label rides `hasToken` — the server's answer to
 *  whether a token exists. Behaviour-level mounting of the header window
 *  action needs an action-bar provider (a bare mount degrades it to
 *  no-ops, the round-6 finding), so this lane pins the two READERS of the
 *  flag at source: the window action's label and the confirm dialog's
 *  confirmLabel. Both must stay ternary on `hasToken.value`, and the
 *  flag must be fed from `result.hasToken` (not the invented `token` key
 *  round 2 shipped). */
const SOURCE = readFileSync(
  path.join(process.cwd(), "src/views/NetMcpView.tsx"),
  "utf8",
);
const blankComments = (text: string): string => text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
const CODE = blankComments(SOURCE);

describe("NetMcpView's rotate-vs-mint label follows the server's token flag", () => {
  it("the label reads hasToken in both places it is written", () => {
    // MUT:netmcp-hastoken-label — replacing either ternary with a fixed
    // string reddens (the flag would stop shaping the UI).
    const readers = CODE.match(/hasToken\.value \? t\("net\.mcp\.rotate"\) : t\("net\.mcp\.mint"\)/g);
    expect(readers?.length, "both the window action and the confirm use the ternaries").toBe(2);
  });

  it("the flag is fed from the server's hasToken field", () => {
    // MUT:netmcp-hastoken-source — reintroducing the invented `token`
    // key (round 2's stub shape) reddens.
    expect(CODE).toContain("hasToken.value = result.hasToken;");
    // NOTE: `result.token` is legitimate — the MINT reply
    // (`admin.mcp.put`) carries a token string. Only the GET slice's type
    // must not invent one; that is the next assertion's job.
  });

  it("the GET slice's wire type carries the boolean, not a token string", () => {
    // The `McpGet` interface the load reads: `tools` + `hasToken`, and NO
    // token field (round 2's stub invented `token`, which the view
    // tolerated silently and every switch rendered from the CATALOG).
    expect(CODE).toMatch(/hasToken: boolean;/);
    const iface = CODE.slice(CODE.indexOf("interface McpGet"), CODE.indexOf("}", CODE.indexOf("interface McpGet")));
    expect(iface).not.toMatch(/token\s*:/);
  });
});
