// Pure ustar writer for the upload of a dropped folder (and the e2e test): only Uint8Array and TextEncoder, no DOM.

export type TarEntry = { path: string; data: Uint8Array };

const block = 512;
const maxSize = 0o77777777777; // 11 octal digits

const encoder = new TextEncoder();

/**
 * Files and folders that never belong in a deploy: version control and macOS metadata (the skip list of
 * `npme deploy`; the server skips __MACOSX/, .DS_Store and ._* too).
 */
export function skippedEntry(name: string): boolean {
  return name === ".git" || name === ".DS_Store" || name === "__MACOSX" || name.startsWith("._");
}

/** Writes value as zero-padded octal of width-1 digits plus a NUL into h at offset. */
function octal(h: Uint8Array, offset: number, width: number, value: number): void {
  h.set(encoder.encode(value.toString(8).padStart(width - 1, "0") + "\0"), offset);
}

const maxPath = 4096;

/** name (≤ 100 bytes) and prefix (≤ 155 bytes) of path: the prefix ends before a "/" that the name does not include; null when none fits. */
function splitPath(bytes: Uint8Array): { name: Uint8Array; prefix: Uint8Array } | null {
  if (bytes.length <= 100) return { name: bytes, prefix: new Uint8Array(0) };
  // The longest prefix that fits keeps the name short; the "/" itself is in neither field.
  for (let i = Math.min(155, bytes.length - 2); i > 0; i--) {
    if (bytes[i] === 0x2f && bytes.length - i - 1 <= 100) {
      return { prefix: bytes.subarray(0, i), name: bytes.subarray(i + 1) };
    }
  }
  return null;
}

/** A PAX record "<len> path=<path>\n"; len counts its own digits. */
function paxRecord(path: Uint8Array): Uint8Array {
  const rest = path.length + " path=".length + 1;
  let len = rest + 1;
  while (String(len).length + rest !== len) len = String(len).length + rest;
  return new Uint8Array([...encoder.encode(`${len} path=`), ...path, 0x0a]);
}

function finish(h: Uint8Array): Uint8Array {
  h.fill(0x20, 148, 156);
  let sum = 0;
  for (const b of h) sum += b;
  // Six octal digits, NUL, space (the classic layout every reader accepts).
  h.set(encoder.encode(sum.toString(8).padStart(6, "0") + "\0 "), 148);
  return h;
}

function baseHeader(name: Uint8Array, size: number, mtime: number, type: string): Uint8Array {
  const h = new Uint8Array(block);
  h.set(name, 0);
  octal(h, 100, 8, 0o644);
  octal(h, 108, 8, 0);
  octal(h, 116, 8, 0);
  octal(h, 124, 12, size);
  octal(h, 136, 12, Math.max(0, Math.floor(mtime)));
  h[156] = type.charCodeAt(0);
  h.set(encoder.encode("ustar\0"), 257);
  h.set(encoder.encode("00"), 263);
  return h;
}

/**
 * The header bytes of a regular file (mode 0644, uid/gid 0): one 512-byte ustar header, or, when the path does not
 * fit ustar's prefix + name, a PAX extended header (typeflag "x") with its record block first. mtime is in unix seconds.
 * The checksum is computed per POSIX: the byte sum with the checksum field counted as eight spaces.
 */
export function tarHeader(path: string, size: number, mtime: number): Uint8Array {
  if (!Number.isInteger(size) || size < 0 || size > maxSize) throw new Error(`The file is too large for a tar archive: ${path}`);
  const bytes = encoder.encode(path);
  if (bytes.length > maxPath) throw new Error(`The path is too long for a tar archive: ${path}`);
  const split = splitPath(bytes);
  if (split) {
    const h = baseHeader(split.name, size, mtime, "0");
    h.set(split.prefix, 345);
    return finish(h);
  }
  const record = paxRecord(bytes);
  const pax = finish(baseHeader(encoder.encode("PaxHeader"), record.length, mtime, "x"));
  // Readers that know PAX use the record; the entry itself carries the cut-off start of the path.
  const entry = finish(baseHeader(bytes.subarray(0, 100), size, mtime, "0"));
  const out = new Uint8Array(2 * block + Math.ceil(record.length / block) * block);
  out.set(pax, 0);
  out.set(record, block);
  out.set(entry, out.length - block);
  return out;
}

/** A ustar archive of the entries in the given order: header, data padded to 512 bytes, then two empty blocks. */
export function tarBytes(entries: TarEntry[], mtime: number): Uint8Array {
  const headers = entries.map((e) => tarHeader(e.path, e.data.length, mtime));
  let total = 2 * block;
  headers.forEach((h, i) => (total += h.length + Math.ceil(entries[i].data.length / block) * block));
  const out = new Uint8Array(total);
  let pos = 0;
  entries.forEach((e, i) => {
    out.set(headers[i], pos);
    pos += headers[i].length;
    out.set(e.data, pos);
    pos += Math.ceil(e.data.length / block) * block;
  });
  return out;
}
