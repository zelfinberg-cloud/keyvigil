import { sideBySide, type SideRow } from "@/lib/line-diff";

type Block = { kind: "rows"; rows: SideRow[] } | { kind: "gap"; count: number };

function collapse(rows: SideRow[], context = 3): Block[] {
  const changed = rows.map((r) => r.left?.kind !== "same" || r.right?.kind !== "same");
  const keep = rows.map((_, i) => changed.slice(Math.max(0, i - context), i + context + 1).some(Boolean));
  const out: Block[] = [];
  let i = 0;
  while (i < rows.length) {
    if (keep[i]) {
      const start = i;
      while (i < rows.length && keep[i]) i++;
      out.push({ kind: "rows", rows: rows.slice(start, i) });
    } else {
      const start = i;
      while (i < rows.length && !keep[i]) i++;
      out.push({ kind: "gap", count: i - start });
    }
  }
  return out;
}

const CELL: Record<string, string> = { same: "", del: "bg-red-50 text-red-900", add: "bg-emerald-50 text-emerald-900" };

/** Side-by-side line diff with unchanged runs collapsed. */
export function SideDiff({ before, after, label, testId }: { before: string; after: string; label: string; testId?: string }) {
  const rows = sideBySide(before, after);
  const changes = rows.filter((r) => r.left?.kind !== "same" || r.right?.kind !== "same").length;
  const blocks = collapse(rows);
  return (
    <div data-testid={testId} data-changes={changes}>
      <p className="px-5 pb-2 pt-3 text-[12.5px] text-muted">{label} · {changes ? changes + " changed line" + (changes === 1 ? "" : "s") : "no changes"}</p>
      <div className="overflow-x-auto border-t border-line">
        <table className="mono w-full min-w-[760px] table-fixed text-[11.5px] leading-[1.6]">
          <caption className="sr-only">{label}: before on the left, after on the right</caption>
          <tbody>
            {blocks.map((b, bi) =>
              b.kind === "gap" ? (
                <tr key={bi}><td colSpan={4} className="bg-paper px-4 py-1 text-center text-[11px] text-muted">⋯ {b.count} unchanged line{b.count === 1 ? "" : "s"}</td></tr>
              ) : (
                b.rows.map((r, ri) => (
                  <tr key={bi + "-" + ri}>
                    <td className="w-10 select-none border-r border-line px-2 text-right text-muted/70">{r.left?.n ?? ""}</td>
                    <td className={"whitespace-pre-wrap break-all px-3 " + (r.left ? CELL[r.left.kind] : "bg-paper/60")}>{r.left ? (r.left.kind === "del" ? "− " : "  ") + r.left.text : ""}</td>
                    <td className="w-10 select-none border-x border-line px-2 text-right text-muted/70">{r.right?.n ?? ""}</td>
                    <td className={"whitespace-pre-wrap break-all px-3 " + (r.right ? CELL[r.right.kind] : "bg-paper/60")}>{r.right ? (r.right.kind === "add" ? "+ " : "  ") + r.right.text : ""}</td>
                  </tr>
                ))
              )
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
