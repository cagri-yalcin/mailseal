// IP addresses as whole numbers.

export function parseV4(text) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!match) return null;
  let value = 0n;
  for (const part of match.slice(1)) {
    if (Number(part) > 255 || /^0\d/.test(part)) return null;
    value = (value << 8n) | BigInt(part);
  }
  return value;
}

export function parseV6(text) {
  let rest = text;
  let tail = [];
  const dotted = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(rest);
  if (dotted) {
    const four = parseV4(dotted[2]);
    if (four === null) return null;
    tail = [four >> 16n, four & 0xffffn];
    rest = dotted[1].endsWith("::") ? dotted[1] : dotted[1].slice(0, -1);
  }
  const halves = rest.split("::");
  if (halves.length > 2) return null;
  const read = (half) => (half === "" ? [] : half.split(":").map((g) => (/^[0-9a-f]{1,4}$/i.test(g) ? BigInt(`0x${g}`) : null)));
  const left = read(halves[0]);
  const right = [...(halves.length === 2 ? read(halves[1]) : []), ...tail];
  if ([...left, ...right].includes(null)) return null;
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  return [...left, ...Array(missing).fill(0n), ...right].reduce((value, group) => (value << 16n) | group, 0n);
}

/** An IPv4 address written as IPv6 (::ffff:192.0.2.1) counts as IPv4, as RFC 7208 asks. */
export function parseAddress(text) {
  const four = parseV4(text);
  if (four !== null) return { version: 4, value: four, text };
  const six = parseV6(text);
  if (six === null) return null;
  if (six >> 32n === 0xffffn) return { version: 4, value: six & 0xffffffffn, text };
  return { version: 6, value: six, text };
}

export function inNetwork(address, network, bits, version) {
  const shift = BigInt((version === 4 ? 32 : 128) - bits);
  return address >> shift === network >> shift;
}
