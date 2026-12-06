import ts from "typescript";

/**
 * Blank COMMENT ranges only, length-preserving (string literals and
 * indentation survive: each comment is replaced by spaces of its own
 * length, so line- and indentation-anchored pins keep working).
 *
 * History (2026-12-06, three failed attempts before this shape): the
 * house walk collected trivia with `ts.forEachChild` — trivia are never
 * visited as children, so it blanked NOTHING. The scanner lanes missed
 * comments wholesale (comment tokens stop emitting after the first
 * template) or in JSX children (a brace-expression comment container has
 * getStart == getFullStart, and its comment hides INSIDE its own span,
 * out of reach of leading-range lookups). What works: walk the AST, take
 * comments from every node's full-start GAP (pure trivia by
 * construction), and — for brace-expression containers in JSX children —
 * regex the inside of their braces, whose content there is only the
 * comment and whitespace.
 */
export function blankComments(name: string, text: string): string {
  const kind = name.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, false, kind);
  const ranges: Array<[number, number]> = [];
  const commentsIn = (from: number, to: number): void => {
    if (to <= from) return;
    const slice = text.slice(from, to);
    for (const match of slice.matchAll(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g)) {
      ranges.push([from + match.index, from + match.index + match[0].length]);
    }
  };
  const visit = (node: ts.Node): void => {
    const full = node.getFullStart();
    const start = node.getStart(sf);
    commentsIn(full, start);
    if (node.kind === ts.SyntaxKind.JsxExpression) {
      commentsIn(start + 1, node.getEnd() - 1);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  ranges.sort((a, b) => a[0] - b[0]);
  let out = "";
  let copied = 0;
  for (const [start, end] of ranges) {
    if (start < copied) continue;
    out += text.slice(copied, start) + " ".repeat(end - start);
    copied = end;
  }
  return out + text.slice(copied);
}
