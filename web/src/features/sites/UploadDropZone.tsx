import { FileArchive, FolderOpen, FolderUp, X } from "lucide-react";
import { useEffect, useId, useRef, useState, type DragEvent } from "react";
import type { Problem } from "../../api/client";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import { toast } from "../../components/ui/toast";
import { cn } from "../../lib/cn";
import { formatBytes, formatNumber } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { maxUploadBytes } from "./api";
import { skippedEntry, tarHeader } from "./tar";

/** What an upload function answers: the new version's number and whether it goes live; the rest is shown when set. */
export type UploadOutcome = {
  number: number;
  activated: boolean;
  files?: number;
  sizeBytes?: number;
  /** Addresses that serve the version (sites). */
  urls?: string[];
  /** The version is being built (apps with a build command). */
  building?: boolean;
};

/** Sends the archive; onProgress gets the sent bytes, an abort of signal rejects with an AbortError. */
export type UploadFn = (
  archive: Blob,
  opts: { activate: boolean; label: string },
  onProgress: (loaded: number, total: number) => void,
  signal: AbortSignal,
) => Promise<UploadOutcome>;

/**
 * Limits and texts per kind. The limits are those of the server (422 site_archive_invalid / app_archive_invalid);
 * they are checked before the browser reads the files.
 */
const kinds = {
  site: {
    maxFiles: 20_000,
    maxUnpacked: 1024 * 1024 * 1024,
    maxUnpackedText: "1 GiB",
    title: "Drop your build folder or an archive here",
    help: "The folder (for example dist) is packed in your browser. Archives: .zip, .tar.gz, .tgz or .tar, at most 256 MiB, with index.html at the top or in its only folder.",
    emptyHint: "Drop the build output folder, for example dist, that contains index.html.",
    tooLargeHint: "Drop only the build output folder, not the whole project.",
    archiveTooLargeHint: "Leave out source maps or large media, or serve them from elsewhere.",
    folderLabel: "Build folder",
    activateLabel: "Make live after upload",
  },
  app: {
    maxFiles: 200_000,
    maxUnpacked: 2 * 1024 * 1024 * 1024,
    maxUnpackedText: "2 GiB",
    title: "Drop your app folder or an archive here",
    help: "The folder is packed in your browser; leave node_modules and build output out, the build command creates them. Archives: .zip, .tar.gz, .tgz or .tar, at most 256 MiB. A Node.js app needs package.json at the top or in its only folder.",
    emptyHint: "Drop the app folder that contains package.json (Node.js) or your PHP files.",
    tooLargeHint: "Leave node_modules, build output and large media out of the folder.",
    archiveTooLargeHint: "Leave node_modules, build output and large media out of the archive; the build command installs and builds.",
    folderLabel: "App folder",
    activateLabel: "Make live when ready",
  },
};

type Kind = keyof typeof kinds;

const archiveRe = /\.(zip|tar\.gz|tgz|tar)$/i;

type Picked = { path: string; file: File };

type Phase =
  | { kind: "idle" }
  | { kind: "packing"; files: number }
  | { kind: "uploading"; name: string; loaded: number; total: number };

function readFile(entry: FileSystemFileEntry): Promise<File> {
  return new Promise((resolve, reject) => entry.file(resolve, reject));
}

/** All entries of a directory: readEntries answers in batches until an empty one. */
async function readDir(entry: FileSystemDirectoryEntry): Promise<FileSystemEntry[]> {
  const reader = entry.createReader();
  const out: FileSystemEntry[] = [];
  for (;;) {
    const batch = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
    if (batch.length === 0) return out;
    out.push(...batch);
  }
}

/** Walks dropped entries in name order; the folder name stays as the first path part (the server strips it). */
async function collect(entries: FileSystemEntry[], prefix: string, out: Picked[], maxFiles: number): Promise<void> {
  for (const e of [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    if (skippedEntry(e.name)) continue;
    if (e.isDirectory) await collect(await readDir(e as FileSystemDirectoryEntry), `${prefix}${e.name}/`, out, maxFiles);
    else if (e.isFile) out.push({ path: prefix + e.name, file: await readFile(e as FileSystemFileEntry) });
    if (out.length > maxFiles) return;
  }
}

/** Files of a folder chosen with the folder picker (webkitRelativePath = "dist/assets/app.js"). */
function fromFolderInput(list: FileList): Picked[] {
  const out: Picked[] = [];
  for (const file of Array.from(list)) {
    const path = file.webkitRelativePath || file.name;
    const parts = path.split("/");
    if (parts.some(skippedEntry)) continue;
    out.push({ path, file });
  }
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

const problemOf = (detail: string, hint: string, code = "invalid_input"): Problem => ({ status: 0, code, detail, hint });

/** The gzip output of the folder passed the upload limit: packing stops there. */
class ArchiveTooLarge extends Error {}

/**
 * Packs the files, in the given order, into a tar.gz in the browser (the layout of tarBytes). The tar is a Blob of
 * headers and the File objects, so the files are read while compressing, not copied into memory first. Browsers
 * without CompressionStream send the plain tar (the server accepts it). An abort of signal stops the compression.
 */
async function pack(files: Picked[], signal: AbortSignal): Promise<Blob> {
  const mtime = Math.floor(Date.now() / 1000);
  const parts: BlobPart[] = [];
  for (const f of files) {
    parts.push(tarHeader(f.path, f.file.size, mtime) as Uint8Array<ArrayBuffer>, f.file);
    const pad = (512 - (f.file.size % 512)) % 512;
    if (pad > 0) parts.push(new Uint8Array(pad));
  }
  parts.push(new Uint8Array(1024));
  const tar = new Blob(parts);
  if (typeof CompressionStream === "undefined") return tar;
  // Counts the compressed bytes and stops above the upload limit, so a huge folder is not gzipped fully into memory.
  let total = 0;
  const counter = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      total += chunk.byteLength;
      if (total > maxUploadBytes) throw new ArchiveTooLarge();
      controller.enqueue(chunk);
    },
  });
  return new Response(tar.stream().pipeThrough(new CompressionStream("gzip"), { signal }).pipeThrough(counter)).blob();
}

/** What happens next with an uploaded version. */
function nextStep(kind: Kind, r: UploadOutcome): string {
  if (kind === "site") return r.activated ? "It is live." : "It is not live yet: activate it in the list below.";
  if (r.activated)
    return r.building
      ? "It is being built and becomes the active version when the build is done; a running app switches once the new instance is healthy."
      : "It becomes the active version; a running app switches once the new instance is healthy.";
  return r.building ? "It is being built; activate it in the list below when it is ready." : "It is not live yet: activate it in the list below.";
}

function UploadDone({ kind, result }: { kind: Kind; result: UploadOutcome }) {
  const urls = result.urls ?? [];
  const counted = result.files !== undefined && result.sizeBytes !== undefined;
  return (
    <div role="status" className="rounded-lg border border-ok/30 bg-ok-soft px-3.5 py-2.5 text-[13px]">
      <p className="font-medium">
        Version #{result.number} uploaded
        {counted ? `: ${formatNumber(result.files ?? 0)} ${result.files === 1 ? "file" : "files"}, ${formatBytes(result.sizeBytes ?? 0)}.` : "."}{" "}
        {nextStep(kind, result)}
      </p>
      {result.activated && urls.length > 0 && (
        <p className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5">
          {urls.map((u) => (
            <a key={u} href={u} target="_blank" rel="noreferrer noopener" className="font-mono text-accent underline-offset-2 hover:underline">
              {u}
            </a>
          ))}
        </p>
      )}
    </div>
  );
}

/**
 * Upload of a new version: drop a folder (packed as tar.gz in the browser) or an archive (.zip, .tar.gz, .tgz, .tar,
 * sent as is), or pick one with the buttons. Shows upload progress and can cancel. name is the site or app (toasts),
 * upload sends the archive, kind picks the limits and texts.
 */
export function UploadDropZone({ name, upload, kind = "site" }: { name: string; upload: UploadFn; kind?: Kind }) {
  const k = kinds[kind];
  const id = useId();
  const archiveInput = useRef<HTMLInputElement>(null);
  const folderInput = useRef<HTMLInputElement>(null);
  const abort = useRef<AbortController | null>(null);
  const [over, setOver] = useState(false);
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const [activate, setActivate] = useState(true);
  const [label, setLabel] = useState("");
  const [problem, setProblem] = useState<Problem | null>(null);
  const [done, setDone] = useState<UploadOutcome | null>(null);
  const busy = phase.kind !== "idle";

  // Leaving the page cancels a running packing or upload.
  useEffect(() => () => abort.current?.abort(), []);
  // The folder picker attribute is not in React's input types.
  useEffect(() => {
    folderInput.current?.setAttribute("webkitdirectory", "");
  }, []);

  const cancelled = () => toast({ title: "Upload cancelled", description: name });

  /** Ends a run: no abort target, the drop zone is idle again. */
  const finish = () => {
    abort.current = null;
    setPhase({ kind: "idle" });
  };

  const send = async (archive: Blob, what: string, ctrl: AbortController) => {
    if (archive.size > maxUploadBytes) {
      setProblem(problemOf(`The archive is ${formatBytes(archive.size)}, more than 256 MiB.`, k.archiveTooLargeHint, "body_too_large"));
      finish();
      return;
    }
    setPhase({ kind: "uploading", name: what, loaded: 0, total: archive.size });
    try {
      const res = await upload(
        archive,
        { activate, label: label.trim() },
        (loaded, total) => setPhase({ kind: "uploading", name: what, loaded, total }),
        ctrl.signal,
      );
      setDone(res);
      setLabel("");
      const live = kind === "site" ? `${name} is live with it.` : `It becomes the active version of ${name}; a running app switches once the new instance is healthy.`;
      toast({ title: `Version #${res.number} uploaded`, description: res.activated ? live : name });
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") cancelled();
      else setProblem(toProblem(e));
    } finally {
      finish();
    }
  };

  const start = async (load: () => Promise<Picked[]>) => {
    setProblem(null);
    setDone(null);
    // Created before packing, so Cancel and leaving the page also stop the packing and no upload starts later.
    const ctrl = new AbortController();
    abort.current = ctrl;
    setPhase({ kind: "packing", files: 0 });
    let archive: Blob;
    let name: string;
    try {
      const files = await load();
      ctrl.signal.throwIfAborted();
      if (files.length === 0) {
        setProblem(problemOf("The folder has no files.", k.emptyHint));
        finish();
        return;
      }
      if (files.length > k.maxFiles) {
        setProblem(problemOf(`The folder has more than ${formatNumber(k.maxFiles)} files.`, k.tooLargeHint));
        finish();
        return;
      }
      const size = files.reduce((n, f) => n + f.file.size, 0);
      if (size > k.maxUnpacked) {
        setProblem(problemOf(`The folder holds ${formatBytes(size)}, more than ${k.maxUnpackedText}.`, k.tooLargeHint));
        finish();
        return;
      }
      setPhase({ kind: "packing", files: files.length });
      archive = await pack(files, ctrl.signal);
      ctrl.signal.throwIfAborted();
      name = `${files[0].path.split("/")[0] || "folder"} (${formatNumber(files.length)} ${files.length === 1 ? "file" : "files"})`;
    } catch (e) {
      if (ctrl.signal.aborted) cancelled();
      else if (e instanceof ArchiveTooLarge) setProblem(problemOf("The packed folder is more than 256 MiB.", k.archiveTooLargeHint, "body_too_large"));
      else setProblem(problemOf(e instanceof Error ? e.message : String(e), "Check that the browser may read the folder, then try again."));
      finish();
      return;
    }
    await send(archive, name, ctrl);
  };

  const sendFile = (file: File) => {
    setProblem(null);
    setDone(null);
    if (archiveRe.test(file.name)) {
      const ctrl = new AbortController();
      abort.current = ctrl;
      void send(file, file.name, ctrl);
    }
    // A single loose file (index.html) becomes a one-file archive.
    else void start(async () => [{ path: file.name, file }]);
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    if (busy) return;
    // The entries must be taken during the drop event; the list is empty afterwards.
    const items = Array.from(e.dataTransfer.items).filter((i) => i.kind === "file");
    const entries = items.map((i) => i.webkitGetAsEntry()).filter((x): x is FileSystemEntry => x !== null);
    const files = Array.from(e.dataTransfer.files);
    // A single file, or a drop without file system entries (some browsers): send the file.
    if ((entries.length === 1 && entries[0].isFile && files.length === 1) || (entries.length === 0 && files.length === 1)) {
      sendFile(files[0]);
      return;
    }
    if (entries.length === 0) return;
    void start(async () => {
      const out: Picked[] = [];
      await collect(entries, "", out, k.maxFiles);
      return out;
    });
  };

  const percent = phase.kind === "uploading" && phase.total > 0 ? Math.min(100, Math.round((phase.loaded / phase.total) * 100)) : 0;

  return (
    <section aria-labelledby={`${id}-title`} className="space-y-3">
      <h2 id={`${id}-title`} className="text-[15px] font-semibold">
        Upload a version
      </h2>
      <div
        onDragOver={(e) => {
          e.preventDefault();
          e.dataTransfer.dropEffect = busy ? "none" : "copy";
          if (!busy) setOver(true);
        }}
        onDragLeave={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(false);
        }}
        onDrop={onDrop}
        className={cn(
          "rounded-xl border-2 border-dashed border-line bg-surface px-4 py-6 transition-colors sm:px-6",
          over && "border-accent bg-accent-soft/40",
        )}
      >
        {phase.kind === "idle" ? (
          <div className="flex flex-col items-center text-center">
            <div className="mb-3 grid size-10 place-items-center rounded-full bg-raised text-muted">
              <FolderUp className="size-5" aria-hidden />
            </div>
            <p className="text-sm font-medium">{k.title}</p>
            <p className="mt-1 max-w-md text-[13px] text-muted">{k.help}</p>
            <div className="mt-4 flex flex-wrap justify-center gap-2">
              <Button variant="secondary" size="sm" onClick={() => folderInput.current?.click()}>
                <FolderOpen aria-hidden />
                Choose folder
              </Button>
              <Button variant="secondary" size="sm" onClick={() => archiveInput.current?.click()}>
                <FileArchive aria-hidden />
                Choose archive
              </Button>
            </div>
          </div>
        ) : phase.kind === "packing" ? (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p role="status" className="text-sm text-muted">
              Packing {phase.files > 0 ? `${formatNumber(phase.files)} ${phase.files === 1 ? "file" : "files"}` : "the folder"}…
            </p>
            <Button variant="secondary" size="sm" onClick={() => abort.current?.abort()}>
              <X aria-hidden />
              Cancel
            </Button>
          </div>
        ) : (
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 text-sm">
              <span className="min-w-0 font-medium break-all">{phase.name}</span>
              <span role="status" className="text-[13px] text-muted tabular-nums">
                {percent < 100
                  ? `Uploading ${formatBytes(phase.loaded)} of ${formatBytes(phase.total)} (${percent}%)`
                  : "Unpacking and checking on the server…"}
              </span>
            </div>
            <div
              role="progressbar"
              aria-label="Upload progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={percent}
              className="h-2 overflow-hidden rounded-full bg-raised"
            >
              <div className="h-full rounded-full bg-accent transition-[width]" style={{ width: `${percent}%` }} />
            </div>
            <div className="flex justify-end">
              <Button variant="secondary" size="sm" onClick={() => abort.current?.abort()}>
                <X aria-hidden />
                Cancel
              </Button>
            </div>
          </div>
        )}
        <input
          ref={archiveInput}
          type="file"
          accept=".zip,.tar.gz,.tgz,.tar"
          aria-label="Archive file"
          className="sr-only"
          tabIndex={-1}
          disabled={busy}
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) sendFile(f);
          }}
        />
        <input
          ref={folderInput}
          type="file"
          multiple
          aria-label={k.folderLabel}
          className="sr-only"
          tabIndex={-1}
          disabled={busy}
          onChange={(e) => {
            const list = e.target.files;
            if (!list || list.length === 0) return;
            const files = fromFolderInput(list);
            e.target.value = "";
            void start(async () => files);
          }}
        />
      </div>
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:gap-6">
        <div className="flex items-center gap-2 sm:pb-2">
          <Checkbox id={`${id}-activate`} checked={activate} onCheckedChange={(c) => setActivate(c === true)} disabled={busy} />
          <label htmlFor={`${id}-activate`} className="text-sm">
            {k.activateLabel}
          </label>
        </div>
        <div className="min-w-0 flex-1 sm:max-w-sm">
          <label htmlFor={`${id}-label`} className="mb-1.5 block text-sm font-medium">
            Label <span className="font-normal text-muted">(optional)</span>
          </label>
          <Input
            id={`${id}-label`}
            value={label}
            maxLength={200}
            disabled={busy}
            placeholder="For example v1.4.0 or a commit SHA"
            onChange={(e) => setLabel(e.target.value)}
          />
        </div>
      </div>
      <ProblemAlert problem={problem} />
      {done && <UploadDone kind={kind} result={done} />}
    </section>
  );
}
