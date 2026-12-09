/**
 * The inline scripts and styles in an HTML document, and where its doctype ends.
 * Shared by the Verify extension (which reads a served page) and the manifest
 * builder (which lists a release's inline scripts). No DOM, no dependencies.
 *
 * Deliberately small. It need not agree with the browser's parser in every
 * corner, because it does not decide what runs: it proposes the hashes of the
 * scripts it found, and the browser enforces a CSP that allows only those. A
 * script this misses is blocked by the browser; a "script" this finds that the
 * browser does not run costs nothing. The only dangerous direction — approving a
 * script the browser then runs with different text — cannot happen, because a CSP
 * hash is over the exact text.
 */
export interface InlineElement {
  kind: 'script' | 'style';
  body: string;
  /** For a script: it has a src attribute (external — checked by hash when it loads). */
  external: boolean;
  /** For a script: a type the browser does not run as script (e.g. application/ld+json). */
  inert: boolean;
}

const RUNNABLE_TYPES = new Set(['', 'text/javascript', 'application/javascript', 'module', 'text/ecmascript', 'application/ecmascript']);

/** Attributes of a start tag, lower-cased names; values unquoted. */
function attributes(tag: string): Map<string, string> {
  const out = new Map<string, string>();
  const re = /([^\s"'>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
  for (const m of tag.matchAll(re)) out.set(m[1]!.toLowerCase(), m[2] ?? m[3] ?? m[4] ?? '');
  return out;
}

/**
 * The next comment, `<script` or `<style` start (each tag name followed by white space,
 * "/" or ">"). One linear regex scan: a loop of `indexOf('<')` and `startsWith(…, pos)`
 * was quadratic in V8 once optimised (red team: 512 KiB of "</<</scrip" took 78 s), and
 * a page is up to 16 MiB.
 *
 * Case-insensitive on the text itself, never on a lower-cased copy: "İ" (U+0130) lower-cases
 * to two code units, so indexes found in a copy were off by one for each "İ" before a
 * script (red team). The `i` flag WITHOUT `u` folds ASCII letters only, as the HTML
 * tokenizer does (with `u`, "ſ" and the Kelvin sign would fold to "s" and "k").
 */
const NEXT = /<!--|<script(?=[\s>\/])|<style(?=[\s>\/])/gi;

export function inlineElements(html: string): InlineElement[] {
  const out: InlineElement[] = [];
  const next = new RegExp(NEXT.source, 'gi');
  const closers = { script: /<\/script[\s/>]/gi, style: /<\/style[\s/>]/gi };
  let i = 0;
  while (i < html.length) {
    next.lastIndex = i;
    const hit = next.exec(html);
    if (!hit) break;
    const lt = hit.index;
    if (hit[0] === '<!--') {
      const end = html.indexOf('-->', lt + 4);
      i = end < 0 ? html.length : end + 3;
      continue;
    }
    const kind = hit[0].toLowerCase() === '<script' ? 'script' : 'style';
    // The start tag ends at the first ">" outside a quoted attribute value.
    let j = lt + 1;
    let quote = '';
    for (; j < html.length; j++) {
      const c = html[j]!;
      if (quote) {
        if (c === quote) quote = '';
      } else if (c === '"' || c === "'") quote = c;
      else if (c === '>') break;
    }
    const tag = html.slice(lt + 1 + kind.length, j);
    const attrs = attributes(tag);
    // Raw text until the matching end tag: "</script" then whitespace, "/" or ">".
    const closeRe = closers[kind];
    closeRe.lastIndex = j + 1;
    const close = closeRe.exec(html);
    const end = close ? close.index : html.length;
    const body = html.slice(j + 1, end);
    const type = (attrs.get('type') ?? '').trim().toLowerCase();
    out.push({ kind, body, external: kind === 'script' && attrs.has('src'), inert: kind === 'script' && !RUNNABLE_TYPES.has(type) });
    i = close ? close.index + kind.length + 2 : html.length;
  }
  return out;
}

/** Where to put a <meta> so it precedes every script: right after the doctype. -1 if there is none. */
export function afterDoctype(html: string): number {
  const m = /^\s*<!doctype html\s*>/i.exec(html);
  return m ? m[0].length : -1;
}
