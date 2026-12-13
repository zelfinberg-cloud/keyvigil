export type LineKind = "same" | "del" | "add";
export interface SideRow { left: { n: number; text: string; kind: LineKind } | null; right: { n: number; text: string; kind: LineKind } | null }

/** Deterministic LCS line diff rendered as side-by-side rows (deletions paired with following additions). */
export function sideBySide(oldText: string, newText: string): SideRow[] {
  const a = oldText.replace(/\r\n/g, "\n").split("\n");
  const b = newText.replace(/\r\n/g, "\n").split("\n");
  const m = a.length;
  const n = b.length;
  const lcs: Uint16Array[] = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = m - 1; i >= 0; i--) for (let j = n - 1; j >= 0; j--) lcs[i]![j] = a[i] === b[j] ? lcs[i + 1]![j + 1]! + 1 : Math.max(lcs[i + 1]![j]!, lcs[i]![j + 1]!);
  const ops: { kind: LineKind; ai?: number; bi?: number }[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) ops.push({ kind: "same", ai: i++, bi: j++ });
    else if (lcs[i + 1]![j]! >= lcs[i]![j + 1]!) ops.push({ kind: "del", ai: i++ });
    else ops.push({ kind: "add", bi: j++ });
  }
  while (i < m) ops.push({ kind: "del", ai: i++ });
  while (j < n) ops.push({ kind: "add", bi: j++ });

  const rows: SideRow[] = [];
  for (let k = 0; k < ops.length; ) {
    const op = ops[k]!;
    if (op.kind === "same") {
      rows.push({ left: { n: op.ai! + 1, text: a[op.ai!]!, kind: "same" }, right: { n: op.bi! + 1, text: b[op.bi!]!, kind: "same" } });
      k++;
      continue;
    }
    const dels: number[] = [];
    const adds: number[] = [];
    while (k < ops.length && ops[k]!.kind !== "same") {
      const o = ops[k]!;
      if (o.kind === "del") dels.push(o.ai!);
      else adds.push(o.bi!);
      k++;
    }
    for (let x = 0; x < Math.max(dels.length, adds.length); x++) {
      const d = dels[x];
      const ad = adds[x];
      rows.push({ left: d === undefined ? null : { n: d + 1, text: a[d]!, kind: "del" }, right: ad === undefined ? null : { n: ad + 1, text: b[ad]!, kind: "add" } });
    }
  }
  return rows;
}

/** Rows around the first change whose old or new text matches the anchor, with context lines. */
export function hunkAround(rows: SideRow[], anchor: RegExp, context = 3, maxRows = 34): SideRow[] {
  const start = rows.findIndex((r) => anchor.test(r.left?.text ?? "") || anchor.test(r.right?.text ?? ""));
  if (start < 0) return rows.slice(0, maxRows);
  let first = start;
  while (first < rows.length && rows[first]!.left?.kind === "same" && rows[first]!.right?.kind === "same") first++;
  let end = first;
  let quiet = 0;
  for (let k = first; k < rows.length && end - start < maxRows; k++) {
    const changed = rows[k]!.left?.kind !== "same" || rows[k]!.right?.kind !== "same";
    quiet = changed ? 0 : quiet + 1;
    end = k;
    if (quiet > context) break;
  }
  return rows.slice(Math.max(0, start), end + 1);
}
