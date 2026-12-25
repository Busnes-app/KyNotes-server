export type ZipEntry = { path: string; data: Uint8Array };

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

export function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of data) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/** The size of the record that ends a zip. */
const END = 22;

/**
 * A stored (uncompressed) zip with UTF-8 names, filled in steps. add takes all of its entries or, past the
 * limits, none, and keeps no reference to their bytes. reserve: bytes, and one entry, that add leaves free for
 * finish's last ones. ponytail: no compression and no zip64, whose marks the top values are, so at most
 * 65 534 entries and just under 4 GiB; deflate via CompressionStream("deflate-raw") is the upgrade path.
 */
export function zipFile({ when = new Date(), reserve = 0, maxEntries = 0xfffe, maxBytes = 0xfffffffe } = {}): { add: (entries: ZipEntry[]) => void; finish: (last?: ZipEntry[]) => Blob } {
  const time = (when.getHours() << 11) | (when.getMinutes() << 5) | (when.getSeconds() >> 1);
  const date = (Math.max(0, when.getFullYear() - 1980) << 9) | ((when.getMonth() + 1) << 5) | when.getDate();
  const encoder = new TextEncoder();
  const parts: Blob[] = [];
  const central: Uint8Array<ArrayBuffer>[] = [];
  let offset = 0, centralSize = 0;
  const add = (entries: ZipEntry[]) => {
    if (central.length + entries.length + (reserve ? 1 : 0) > maxEntries) throw new Error("Too many files for one zip");
    const names = entries.map((entry) => encoder.encode(entry.path));
    const size = entries.reduce((sum, entry, i) => sum + 76 + 2 * names[i].length + entry.data.length, offset + centralSize + END + reserve);
    if (size > maxBytes) throw new Error("Export is larger than 4 GiB");
    const added: BlobPart[] = [];
    entries.forEach((entry, i) => {
      const name = names[i];
      const crc = crc32(entry.data);
      const size = entry.data.length;
      const local = new Uint8Array(30 + name.length);
      const l = new DataView(local.buffer);
      l.setUint32(0, 0x04034b50, true);
      l.setUint16(4, 20, true);
      l.setUint16(6, 0x0800, true); // names are UTF-8
      l.setUint16(10, time, true); l.setUint16(12, date, true);
      l.setUint32(14, crc, true); l.setUint32(18, size, true); l.setUint32(22, size, true);
      l.setUint16(26, name.length, true);
      local.set(name, 30);
      const header = new Uint8Array(46 + name.length);
      const c = new DataView(header.buffer);
      c.setUint32(0, 0x02014b50, true);
      c.setUint16(4, 20, true); c.setUint16(6, 20, true);
      c.setUint16(8, 0x0800, true);
      c.setUint16(12, time, true); c.setUint16(14, date, true);
      c.setUint32(16, crc, true); c.setUint32(20, size, true); c.setUint32(24, size, true);
      c.setUint16(28, name.length, true);
      c.setUint32(42, offset, true);
      header.set(name, 46);
      central.push(header);
      centralSize += header.length;
      added.push(local, entry.data as Uint8Array<ArrayBuffer>);
      offset += local.length + size;
    });
    parts.push(new Blob(added)); // copies the bytes; a browser may keep them on disk
  };
  const finish = (last: ZipEntry[] = []) => {
    reserve = 0;
    if (last.length) add(last);
    const end = new Uint8Array(END);
    const e = new DataView(end.buffer);
    e.setUint32(0, 0x06054b50, true);
    e.setUint16(8, central.length, true); e.setUint16(10, central.length, true);
    e.setUint32(12, centralSize, true); e.setUint32(16, offset, true);
    return new Blob([...parts, ...central, end], { type: "application/zip" });
  };
  return { add, finish };
}

export function zip(entries: ZipEntry[], when = new Date()): Blob {
  const file = zipFile({ when });
  file.add(entries);
  return file.finish();
}
