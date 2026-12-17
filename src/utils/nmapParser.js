/**
 * Nmap XML (-oX) parser for the Network Scanner module.
 *
 * Runs entirely client-side: the file never leaves the browser.
 *
 * Hardening (SI-10 input validation):
 *   - Size cap enforced before parsing (MAX_NMAP_BYTES).
 *   - Any DOCTYPE / ENTITY declaration is rejected outright. Nmap output
 *     only carries `<!DOCTYPE nmaprun>`, which we strip; anything with an
 *     internal subset or ENTITY declaration is refused (XXE / entity expansion).
 *   - Root element must be <nmaprun>.
 *   - Host and port counts are capped so a hostile file can't hang the tab.
 *   - All values are returned as plain strings/numbers; React escapes on render.
 */

export const MAX_NMAP_BYTES = 10 * 1024 * 1024; // 10 MB
export const MAX_HOSTS = 4096;
export const MAX_PORTS_PER_HOST = 1024;

export class NmapParseError extends Error {
  constructor(message) {
    super(message);
    this.name = 'NmapParseError';
  }
}

// Nmap emits exactly `<!DOCTYPE nmaprun>` (no internal subset). Allow only that.
const SAFE_DOCTYPE_RE = /<!DOCTYPE\s+nmaprun\s*>/i;

function attr(el, name) {
  const v = el?.getAttribute(name);
  return v == null ? '' : v;
}

function toIsoFromEpoch(s) {
  const n = Number(s);
  if (!Number.isFinite(n) || n <= 0) return null;
  return new Date(n * 1000).toISOString();
}

/**
 * @param {string} text  Raw XML text.
 * @param {{ DOMParserImpl?: typeof DOMParser }} [opts]  Injectable for tests.
 * @returns {{
 *   scanner: string, version: string, args: string,
 *   startedAt: string|null, finishedAt: string|null,
 *   hostsUp: number, hostsTotal: number, truncated: boolean,
 *   hosts: Array<{ ip: string, addrType: string, mac: string, hostnames: string[],
 *     os: string, ports: Array<{ port: number, protocol: string, state: string,
 *     service: string, product: string, version: string, tunnel: string }> }>
 * }}
 */
export function parseNmapXml(text, opts = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new NmapParseError('File is empty.');
  }
  if (text.length > MAX_NMAP_BYTES) {
    throw new NmapParseError(`File exceeds ${MAX_NMAP_BYTES / 1024 / 1024} MB limit.`);
  }

  // Strip the one DOCTYPE nmap legitimately emits, then refuse any other DTD.
  const stripped = text.replace(SAFE_DOCTYPE_RE, '');
  if (/<!DOCTYPE/i.test(stripped) || /<!ENTITY/i.test(stripped)) {
    throw new NmapParseError('File contains a DTD or entity declaration. Refusing to parse.');
  }

  const Impl = opts.DOMParserImpl || globalThis.DOMParser;
  if (!Impl) throw new NmapParseError('No XML parser available in this environment.');
  const doc = new Impl().parseFromString(stripped, 'application/xml');

  if (doc.getElementsByTagName('parsererror').length > 0) {
    throw new NmapParseError('File is not well-formed XML.');
  }
  const root = doc.documentElement;
  if (!root || root.nodeName !== 'nmaprun') {
    throw new NmapParseError('Not an Nmap XML report (expected <nmaprun> root). Export with nmap -oX.');
  }

  const finished = root.getElementsByTagName('finished')[0];
  const hostsSummary = root.getElementsByTagName('hosts')[0];

  const hostEls = Array.from(root.getElementsByTagName('host'));
  const truncated = hostEls.length > MAX_HOSTS;
  const hosts = [];

  for (const h of hostEls.slice(0, MAX_HOSTS)) {
    const status = attr(h.getElementsByTagName('status')[0], 'state');
    if (status && status !== 'up') continue;

    let ip = '';
    let addrType = '';
    let mac = '';
    for (const a of Array.from(h.getElementsByTagName('address'))) {
      const t = attr(a, 'addrtype');
      if (t === 'mac') mac = attr(a, 'addr');
      else if (!ip) { ip = attr(a, 'addr'); addrType = t; }
    }
    if (!ip) continue;

    const hostnames = Array.from(h.getElementsByTagName('hostname'))
      .map(n => attr(n, 'name'))
      .filter(Boolean);

    const osMatch = h.getElementsByTagName('osmatch')[0];
    const os = attr(osMatch, 'name');

    const ports = [];
    const portEls = Array.from(h.getElementsByTagName('port')).slice(0, MAX_PORTS_PER_HOST);
    for (const p of portEls) {
      const state = attr(p.getElementsByTagName('state')[0], 'state');
      if (state !== 'open') continue; // ignore closed / filtered / open|filtered
      const portNum = Number(attr(p, 'portid'));
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) continue;
      const svc = p.getElementsByTagName('service')[0];
      ports.push({
        port: portNum,
        protocol: attr(p, 'protocol') || 'tcp',
        state,
        service: attr(svc, 'name'),
        product: attr(svc, 'product'),
        version: attr(svc, 'version'),
        tunnel: attr(svc, 'tunnel'),
      });
    }
    ports.sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol));

    hosts.push({ ip, addrType, mac, hostnames, os, ports });
  }

  return {
    scanner: attr(root, 'scanner') || 'nmap',
    version: attr(root, 'version'),
    args: attr(root, 'args'),
    startedAt: toIsoFromEpoch(attr(root, 'start')),
    finishedAt: toIsoFromEpoch(attr(finished, 'time')),
    hostsUp: Number(attr(hostsSummary, 'up')) || hosts.length,
    hostsTotal: Number(attr(hostsSummary, 'total')) || hostEls.length,
    truncated,
    hosts,
  };
}
