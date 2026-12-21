import { useDeferredValue, useState } from "react";
import { QueryState } from "../../components/QueryState";
import { Badge } from "../../components/ui/badge";
import { Dialog, DialogContent } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { DataTableRows, DataTableToolbar, NoMatch, SortTH, useDataTable } from "../../components/ui/data-table";
import { Table, TBody, TD, TH, THead, TR } from "../../components/ui/table";
import { formatNumber } from "../../lib/format";
import { useSecurityPackages } from "./api";
import { targetLabel } from "./model";

type Package = NonNullable<NonNullable<ReturnType<typeof useSecurityPackages>["data"]>["packages"]>[number];

/** The loaded packages: the search box above asks the server; the filters and sorting work on the answer. */
function PackageTable({ list }: { list: Package[] }) {
  const table = useDataTable(list, {
    filters: [
      { key: "ecosystem", label: "Ecosystem", value: (p) => p.ecosystem },
      { key: "dev", label: "Use", value: (p) => (p.dev ? "dev" : "prod"), options: [{ value: "prod", label: "Production" }, { value: "dev", label: "Dev only" }] },
    ],
    sorts: { name: (p) => p.name, version: (p) => p.version, ecosystem: (p) => p.ecosystem },
    initial: { sort: { key: "name", dir: "asc" } },
  });
  return (
    <>
      <DataTableToolbar table={table} label="Search packages" />
      {table.empty ? (
        <NoMatch table={table} what="packages" />
      ) : (
        <div className="max-h-96 overflow-y-auto">
          <Table>
            <THead>
              <tr>
                <SortTH table={table} sortKey="name">Package</SortTH>
                <SortTH table={table} sortKey="version">Version</SortTH>
                <SortTH table={table} sortKey="ecosystem">Ecosystem</SortTH>
                <TH>Lockfiles</TH>
              </tr>
            </THead>
            <TBody>
              <DataTableRows
                table={table}
                colSpan={4}
                row={(p) => (
                  <TR key={`${p.ecosystem}/${p.name}@${p.version}`}>
                    <TD className="font-mono text-[13px] break-all">
                      {p.name} {p.dev && <Badge>Dev</Badge>}
                    </TD>
                    <TD className="font-mono text-[13px]">{p.version}</TD>
                    <TD className="text-[13px]">{p.ecosystem}</TD>
                    <TD className="font-mono text-xs break-all text-muted">{(p.lockfiles ?? []).join(", ")}</TD>
                  </TR>
                )}
              />
            </TBody>
          </Table>
        </div>
      )}
    </>
  );
}

/** The packages npme read from the lockfiles of the live version of one target, with a name search. */
export function PackagesDialog({ target, onClose }: { target: { kind: "site" | "app"; id: string; name: string; preview: string }; onClose: () => void }) {
  const [q, setQ] = useState("");
  const deferred = useDeferredValue(q.trim());
  const packages = useSecurityPackages(target.kind, target.id, target.preview, deferred);
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent wide title={`Packages of ${targetLabel(target.name, target.preview)}`} description="Ecosystem, name and version of every package in the lockfiles of the live version.">
        <Input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search packages" aria-label="Search packages" className="mb-3" />
        <QueryState query={packages} empty={null} isEmpty={() => false}>
          {(res) => {
            const list = res.packages ?? [];
            return list.length === 0 ? (
              <p className="text-sm text-muted">{deferred ? "No package matches." : "No packages recorded."}</p>
            ) : (
              <>
                <PackageTable list={list} />
                {res.truncated && <p className="mt-2 text-[13px] text-muted">Showing the first {formatNumber(list.length)} packages. Search to narrow the list.</p>}
              </>
            );
          }}
        </QueryState>
      </DialogContent>
    </Dialog>
  );
}
