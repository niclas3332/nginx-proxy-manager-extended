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

/** name (≤ 100 bytes) and prefix (≤ 155 bytes) of path: the prefix ends before a "/" that the name does not include. */
function splitPath(path: string): { name: Uint8Array; prefix: Uint8Array } {
  const bytes = encoder.encode(path);
  if (bytes.length <= 100) return { name: bytes, prefix: new Uint8Array(0) };
  // The longest prefix that fits keeps the name short; the "/" itself is in neither field.
  for (let i = Math.min(155, bytes.length - 2); i > 0; i--) {
    if (bytes[i] === 0x2f && bytes.length - i - 1 <= 100) {
      return { prefix: bytes.subarray(0, i), name: bytes.subarray(i + 1) };
    }
  }
  throw new Error(`The path is too long for a tar archive: ${path}`);
}

/**
 * One 512-byte ustar header of a regular file (mode 0644, uid/gid 0). mtime is in unix seconds.
 * The checksum is computed per POSIX: the byte sum with the checksum field counted as eight spaces.
 */
export function tarHeader(path: string, size: number, mtime: number): Uint8Array {
  if (!Number.isInteger(size) || size < 0 || size > maxSize) throw new Error(`The file is too large for a tar archive: ${path}`);
  const { name, prefix } = splitPath(path);
  const h = new Uint8Array(block);
  h.set(name, 0);
  octal(h, 100, 8, 0o644);
  octal(h, 108, 8, 0);
  octal(h, 116, 8, 0);
  octal(h, 124, 12, size);
  octal(h, 136, 12, Math.max(0, Math.floor(mtime)));
  h.fill(0x20, 148, 156);
  h[156] = 0x30; // "0": regular file
  h.set(encoder.encode("ustar\0"), 257);
  h.set(encoder.encode("00"), 263);
  h.set(prefix, 345);
  let sum = 0;
  for (const b of h) sum += b;
  // Six octal digits, NUL, space (the classic layout every reader accepts).
  h.set(encoder.encode(sum.toString(8).padStart(6, "0") + "\0 "), 148);
  return h;
}

/** A ustar archive of the entries in the given order: header, data padded to 512 bytes, then two empty blocks. */
export function tarBytes(entries: TarEntry[], mtime: number): Uint8Array {
  const headers = entries.map((e) => tarHeader(e.path, e.data.length, mtime));
  let total = 2 * block;
  for (const e of entries) total += block + Math.ceil(e.data.length / block) * block;
  const out = new Uint8Array(total);
  let pos = 0;
  entries.forEach((e, i) => {
    out.set(headers[i], pos);
    pos += block;
    out.set(e.data, pos);
    pos += Math.ceil(e.data.length / block) * block;
  });
  return out;
}
