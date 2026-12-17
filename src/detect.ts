// detect.ts — does this tool call BUY a token, and which one, on which chain?
//
// Pure: no network, no OpenClaw import, so every rule here is unit-tested. The guard (guard.ts) only
// asks true402 about what this file returns, so a false positive costs one check and a false negative
// lets one trade through unchecked — neither ever blocks a trade by itself. Blocking needs a verdict.

export type Chain = 'base' | 'ethereum' | 'bsc' | 'solana';

export interface TradeTarget {
  /** 'unsupported' = the call names a chain true402 does not serve: reported, never guessed. */
  chain: Chain | 'unsupported';
  token: string;
  /** The command also names this token on the SELL side. A danger verdict then asks, never blocks:
   *  blocking the exit from a rug would trap its holder (ClawHub scan, 2026-10-20). */
  maybeSold?: boolean;
}

const EVM_ADDRESS = /0x[a-fA-F0-9]{40}\b/g;
// Base58, 32–44 characters: a Solana mint. Only trusted where a parameter or flag NAMES a token —
// free text is full of wallet addresses and signatures that match the same alphabet.
const SOLANA_MINT = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

/** Words that mean "this call acquires a token". */
const TRADE_VERB = /\b(swap|swaps|buy|buys|trade|snipe|ape|purchase|enter|market-buy|limit-buy)\b|tradr-enter|--token-out|--output-mint|--buy-token/i;
/** The same verbs inside a snake_case command (`jupiter_swap 0x…`). Lower case only: an environment
 *  variable such as SWAP_ROUTER=0x… is not an order. */
const SNAKE_VERB = /(?<![a-zA-Z0-9])(swap|swaps|buy|buys|trade|snipe|ape|purchase)(?![a-zA-Z0-9])/;
/** Tool names that trade without an exec command line (MCP tools, plugin tools). */
const TRADE_TOOL = /(swap|buy|trade|snipe|purchase|order)/i;

// Parameter names, compared lower-cased with separators removed (`token_out` = `tokenOut`).
/** The token being RECEIVED. */
const OUT_KEYS = new Set(['tokenout', 'tokensout', 'outputmint', 'outputtoken', 'outputtokens', 'totoken', 'buytoken', 'tokentobuy', 'mintout', 'outmint']);
/** A token, with no direction (single-token buy tools). */
const TOKEN_KEYS = new Set(['token', 'tokenaddress', 'mint']);
/** Often the token, but also used for other contracts: read only when no key above names one to check. */
const CONTRACT_KEYS = new Set(['ca', 'contract', 'contractaddress', 'asset']);
/** The token being SOLD or spent: never a target (blocking the exit from a rug would trap its holder). */
const IN_KEY = /^(from|in|input|sell|src|source|spend|pay|payment)(token|tokens|mint|asset|currency|coin)$|^(token|tokens|mint|asset|currency|coin)(in|from|tosell)$|^(inmint|from|in|sell|src|source|spend)$/;
/** Parameter names whose address is a PERSON, never the token. */
const PARTY_KEYS = /recipient|receiver|wallet|owner|sender|spender|fromaddress|payer|beneficiary|account|user/;
/** Contracts a trade goes THROUGH. Like a party, an address under one is not the token. */
const VENUE_KEYS = /pool|pair|router|factory|hook/;
const CHAIN_KEYS = ['chain', 'network', 'chainid', 'cluster'];
const SIDE_KEYS = ['side', 'action', 'direction', 'type'];

/** Bounds of the walk through nested parameters: a hostile payload cannot make it expensive. Past them
 *  the call is reported as not fully read (UNREAD), never as clean. */
const MAX_DEPTH = 16;
const MAX_NODES = 20_000;
/** The `token` of the target that stands for parameters the walk did not reach. */
export const UNREAD = 'unread parameters';

/** Majors and stablecoins: nothing to learn, and checking them would spend the free allowance. */
const SKIP = new Set(
  [
    '0x0000000000000000000000000000000000000000',
    '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', // native-asset sentinel
    '0x4200000000000000000000000000000000000006', // WETH (Base)
    '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', // USDC (Base)
    '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2', // WETH (Ethereum)
    '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', // USDC (Ethereum)
    '0xdac17f958d2ee523a2206206994597c13d831ec7', // USDT (Ethereum)
    '0x6b175474e89094c44da98b954eedeac495271d0f', // DAI (Ethereum)
    '0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c', // WBNB
    '0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d', // USDC (BSC)
    '0x55d398326f99059ff775485246999027b3197955', // USDT (BSC)
    'so11111111111111111111111111111111111111112', // wrapped SOL
    'epjfwdd5aufqssqem2qn1xzybapc8g4wegggkzwytdt1v', // USDC (Solana)
    'es9vmfrzacermjfrf4h2fyd4kconky11mcce8benwnyb', // USDT (Solana)
  ],
);

const CHAIN_NAMES: Record<string, Chain> = {
  base: 'base', '8453': 'base',
  ethereum: 'ethereum', eth: 'ethereum', homestead: 'ethereum', '1': 'ethereum',
  bsc: 'bsc', bnb: 'bsc', binance: 'bsc', bnbchain: 'bsc', bnbsmartchain: 'bsc', binancesmartchain: 'bsc', smartchain: 'bsc', '56': 'bsc',
  solana: 'solana', sol: 'solana', 'solana:5eykt4usfv8p8njdtrepy1vzqkqzkvdp': 'solana',
};
/** Test networks by name or chain id. One of these anywhere overrides a mainnet name beside it. */
const TESTNET = /test|dev|local|sepolia|goerli|holesky|hoodi|chapel/;
const TESTNET_IDS = new Set(['84532', '11155111', '17000', '560048', '97']);

/** A chain value we do NOT serve (arbitrum, polygon…) means "don't guess": no check rather than a wrong
 *  one. A bare 'mainnet' names Ethereum for a 0x address and Solana for a mint (see target). */
type ChainRead = Chain | 'mainnet' | 'unsupported' | undefined;

/** One spelling per chain value: no case, no separators, hex ids in decimal, no `eip155:`. */
function chainKey(v: unknown): string {
  const s = String(v).toLowerCase().replace(/[\s_-]+/g, '').replace(/^eip155:/, '');
  return /^0x[0-9a-f]{1,12}$/.test(s) ? String(parseInt(s, 16)) : s;
}

function readChain(v: unknown): ChainRead {
  if (v === undefined || v === null || v === '') return undefined;
  const s = chainKey(v);
  if (s === 'mainnet') return 'mainnet';
  if (s === 'mainnetbeta') return 'solana';
  const name = s.replace(/:?mainnet(beta)?$/, '');
  return Object.hasOwn(CHAIN_NAMES, name) ? CHAIN_NAMES[name] : 'unsupported';
}

/** The chain an object names: a test network wins, then the first value more precise than "mainnet". */
function chainOf(o: Record<string, unknown>): ChainRead {
  const byKey = new Map(Object.entries(o).map(([k, v]) => [norm(k), v]));
  const values = CHAIN_KEYS.map((k) => {
    const v = byKey.get(k);
    const one = Array.isArray(v) && v.length === 1 ? v[0] : v;
    if (Array.isArray(one)) return 'several';
    if (!one || typeof one !== 'object') return one;
    const c = one as Record<string, unknown>; // a chain object: { id: 8453, name: 'Base' }
    return c.id ?? c.chainId ?? c.name;
  }).filter((v) => readChain(v) !== undefined);
  if (values.some((v) => TESTNET.test(chainKey(v)) || TESTNET_IDS.has(chainKey(v)))) return 'unsupported';
  const reads = values.map(readChain);
  return reads.find((c) => c !== 'mainnet') ?? reads[0];
}

function norm(k: string): string {
  return k.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function skip(token: string): boolean {
  return SKIP.has(token.toLowerCase());
}

function isEvm(s: string): boolean {
  return /^0x[a-fA-F0-9]{40}$/.test(s);
}

/** Flags naming the token being SOLD or spent (see fromCommand for when that excuses a check). */
const IN_FLAGS = ['token-in', 'input-mint', 'from-token', 'sell-token', 'from', 'in'];
const OUT_FLAGS = ['token-out', 'output-mint', 'to-token', 'buy-token', 'mint', 'token', 'ca'];

function commandOf(params: Record<string, unknown>): string | undefined {
  for (const k of ['command', 'cmd', 'script', 'input']) if (typeof params[k] === 'string') return params[k] as string;
  return undefined;
}

/** Every value of the given flags in a segment (`--token-out 0x…`, `--mint=…`). */
function flags(seg: string, names: string[]): string[] {
  const out: string[] = [];
  for (const n of names) for (const m of seg.matchAll(new RegExp(`--${n}(?:=|\\s+)['"]?([^\\s'"]+)`, 'gi'))) out.push(m[1]);
  return out;
}

/** Chain flag values, quoted names with spaces included ("Base Mainnet"). */
function chainFlags(cmd: string): ChainRead[] {
  return [...cmd.matchAll(/--(?:chain|network|chain-?id|cluster)(?:=|\s+)(?:"([^"\n]*)"|'([^'\n]*)'|['"]?([^\s'"]+))/gi)].map((m) => readChain(m[1] ?? m[2] ?? m[3]));
}

/**
 * The tokens a tool call would buy, or `[]` when it is not a buy (or names no token we can check).
 * `defaultChain` is used for an EVM address when nothing in the call names a chain.
 */
export function detectTrade(toolName: string, params: Record<string, unknown>, defaultChain: Exclude<Chain, 'solana'> = 'base'): TradeTarget[] {
  const found: TradeTarget[] = [];
  const cmd = commandOf(params);
  // Any tool's command-like string is read: a false positive costs one check and never blocks alone.
  if (cmd !== undefined) found.push(...fromCommand(cmd, defaultChain));
  // A trade tool is read from its structured parameters too, so a string field that happens to be
  // called `input` can never hide them.
  if (TRADE_TOOL.test(toolName)) found.push(...fromParams(params, defaultChain));
  const seen = new Set<string>();
  return found.filter((t) => {
    const k = `${t.chain}:${t.token.toLowerCase()}`;
    return seen.has(k) ? false : (seen.add(k), true);
  });
}

/**
 * Fail-closed by construction. Commit review found six ways in a row to make a hand-rolled shell
 * parser misread a command (quotes, comments, `$'…'`, operators inside quotes), so nothing here relies
 * on parsing shell correctly. A misreading can only ADD checks, never remove one:
 * - the command is a trade if ANY part of it uses a trade verb;
 * - the token is checked on the default chain AND every supported chain named anywhere (comments
 *   included); an unsupported chain named anywhere is also reported;
 * - the one exemption (the token being SOLD is not checked, so a rug's holder can still exit) applies
 *   only when the command is unambiguous: no `#`, no `$'…'`, balanced quotes, and every mention of the
 *   token on the sell side. Otherwise every address is checked.
 * Known limit: a token passed through a shell variable is not seen.
 */
function fromCommand(cmd: string, defaultChain: Exclude<Chain, 'solana'>): TradeTarget[] {
  if (!TRADE_VERB.test(cmd) && !SNAKE_VERB.test(cmd)) return [];

  const named = chainFlags(cmd);
  const mainnetNamed = named.includes('mainnet');
  const unsupportedNamed = named.includes('unsupported');
  // The default chain is ALWAYS checked: a chain flag (perhaps inside a comment) can add chains but
  // never remove the one the token most likely lives on. Named chains first.
  const evmNamed = named.map((c) => (c === 'mainnet' ? 'ethereum' : c)).filter((c): c is Exclude<Chain, 'solana'> => c === 'base' || c === 'ethereum' || c === 'bsc');
  const evmChains = [...new Set([...evmNamed, defaultChain])];

  const unambiguous = !/#|\$'/.test(cmd) && (cmd.match(/"/g) ?? []).length % 2 === 0 && (cmd.match(/'/g) ?? []).length % 2 === 0;
  const sold = new Map<string, number>();
  // Any sell-side mention at all, ambiguous command or not: such a token is never BLOCKED, only asked about.
  const soldAny = new Set(flags(cmd, IN_FLAGS).map((v) => v.toLowerCase()));
  for (const seg of cmd.split(/;|&&?|\|\|?|\n/)) {
    const p = /\bawal\b/.test(seg) ? seg.match(/\btrade\s+(\S+)\s+(\S+)\s+(\S+)/) : null;
    if (p) soldAny.add(p[2].replace(/['"]/g, '').toLowerCase());
  }
  if (unambiguous) {
    const markSold = (v: string) => sold.set(v.toLowerCase(), (sold.get(v.toLowerCase()) ?? 0) + 1);
    for (const v of flags(cmd, IN_FLAGS)) markSold(v);
    // `awal trade <amount> <from> <to>`: <from> is what is being sold (awal's syntax only).
    for (const seg of cmd.split(/;|&&?|\|\|?|\n/)) {
      const positional = /\bawal\b/.test(seg) ? seg.match(/\btrade\s+(\S+)\s+(\S+)\s+(\S+)/) : null;
      if (positional) markSold(positional[2].replace(/['"]/g, ''));
    }
  }
  const mentions = (v: string) => cmd.toLowerCase().split(v.toLowerCase()).length - 1;
  const keep = (v: string) => !skip(v) && (sold.get(v.toLowerCase()) ?? 0) < mentions(v);

  const out: TradeTarget[] = [];
  // `maybeSold` (danger then ASKS instead of blocking) only where the command really is unclear: an
  // ambiguous command that names the token on the sell side and NO buy flag names it. In a clear
  // command a token that is also bought is a buy (blocked on danger), and one only sold is not checked.
  const boughtByFlag = new Set(flags(cmd, OUT_FLAGS).map((v) => v.toLowerCase()));
  const maybeSold = (tok: string) => !unambiguous && soldAny.has(tok.toLowerCase()) && !boughtByFlag.has(tok.toLowerCase());
  const push = (t: TradeTarget) => out.push(maybeSold(t.token) ? { ...t, maybeSold: true } : t);
  const evm = [...new Set([...cmd.matchAll(EVM_ADDRESS)].map((m) => m[0]))].filter(keep);
  // Every EVM address that is not a major or the token being sold. A recipient wallet that slips in
  // comes back "not a token", which the guard lets through.
  for (const chain of evmChains) for (const a of evm) push({ chain, token: a });
  if (unsupportedNamed) for (const a of evm) push({ chain: 'unsupported', token: a });

  const pushMint = (token: string) => {
    push({ chain: 'solana', token });
    if (unsupportedNamed) push({ chain: 'unsupported', token });
  };
  // A mint a buy flag names is checked unless every chain named is an EVM one we know.
  const onlyEvm = named.some((c) => c !== undefined) && named.every((c) => c === undefined || c === 'base' || c === 'ethereum' || c === 'bsc');
  if (!onlyEvm) for (const v of flags(cmd, OUT_FLAGS)) if (SOLANA_MINT.test(v) && keep(v)) pushMint(v);
  // A bare mint is trusted when Solana is named, or when the chain is unclear ("mainnet", a name we do
  // not know) and no 0x address could be the token instead.
  const solanaNamed = named.includes('solana');
  if (solanaNamed || ((mainnetNamed || unsupportedNamed) && !/0x[a-fA-F0-9]{40}\b/.test(cmd))) {
    const words = [...new Set(cmd.split(/[\s;|&`()]+/).map((x) => x.replace(/^[^=]*=/, '').replace(/['"]/g, '')))];
    for (const w of words) {
      if (!SOLANA_MINT.test(w) || !keep(w)) continue;
      if (solanaNamed || mainnetNamed) pushMint(w);
      else push({ chain: 'unsupported', token: w });
    }
  }
  return out;
}

/** One order: what it sells. An object inside it belongs to it; a sibling object is another order. */
interface Order { sold: Set<string>; parent?: Order }
interface Candidate { token: string; chain: ChainRead; order: Order }
/** What the keys above a value say about it. */
interface Context { role: 'none' | 'in' | 'out' | 'to' | 'token' | 'other'; chain: ChainRead; selling: boolean; order: Order }

/**
 * Structured parameters, nested objects and arrays included. Every token named as RECEIVED is a target;
 * a token the same order SELLS never is; one sold by another order is asked about. Less explicit keys count only when nothing more explicit does, so a
 * router in `to` cannot hide the token and a pool address is not taken for one.
 */
function fromParams(params: Record<string, unknown>, defaultChain: Exclude<Chain, 'solana'>): TradeTarget[] {
  const out: Candidate[] = [];
  const token: Candidate[] = [];
  const contract: Candidate[] = [];
  const address: Candidate[] = [];
  const to: Candidate[] = [];
  const soldAnywhere = new Set<string>();
  const chains = new Set<ChainRead>();
  let unread = false;

  const sell = (v: string, order: Order) => {
    order.sold.add(v.toLowerCase());
    soldAnywhere.add(v.toLowerCase());
  };
  const leaf = (key: string, raw: string, ctx: Context) => {
    const v = raw.trim();
    if (!isEvm(v) && !SOLANA_MINT.test(v)) return;
    const c = { token: v, chain: ctx.chain, order: ctx.order };
    if (OUT_KEYS.has(key)) return void out.push(c);
    const named = TOKEN_KEYS.has(key);
    const generic = CONTRACT_KEYS.has(key) || key === 'address';
    if (IN_KEY.test(key) || ((named || generic) && ctx.role === 'in')) return sell(v, ctx.order);
    if (ctx.role === 'in') return;
    if ((named && ctx.role === 'to') || ((named || generic) && ctx.role === 'out')) return void out.push(c);
    // `side: sell` beside a token with no direction: it is the one being sold.
    if ((named || generic) && ctx.selling) return sell(v, ctx.order);
    if (named || (generic && ctx.role === 'token')) return void token.push(c);
    if (ctx.role === 'other') return; // a person's or a pool's address
    if (key === 'to' || (generic && ctx.role === 'to')) to.push(c);
    else if (key === 'address') address.push(c);
    else if (generic) contract.push(c);
  };

  const roleOf = (key: string, parent: Context['role']): Context['role'] => {
    if (OUT_KEYS.has(key)) return 'out';
    if (parent === 'in' || IN_KEY.test(key)) return 'in';
    if (parent === 'other' || PARTY_KEYS.test(key) || VENUE_KEYS.test(key)) return 'other';
    if (key === 'to') return 'to';
    return TOKEN_KEYS.has(key) ? 'token' : 'none';
  };

  // Breadth first, so the parameters nearest the top are read before the node limit is reached.
  const queue: { key: string; value: unknown; depth: number; ctx: Context }[] = [{ key: '', value: params, depth: 0, ctx: { role: 'none', chain: undefined, selling: false, order: { sold: new Set() } } }];
  for (let i = 0; i < queue.length; i++) {
    const { key, value, depth, ctx } = queue[i];
    const add = (k: string, v: unknown, c: Context) => {
      if (queue.length < MAX_NODES && depth < MAX_DEPTH) queue.push({ key: k, value: v, depth: depth + 1, ctx: c });
      else if (v && (typeof v === 'object' || typeof v === 'string')) unread = true;
    };
    if (typeof value === 'string') leaf(key, value, ctx);
    else if (Array.isArray(value)) {
      // `path: [sold, …, bought]`: only its last token is received.
      if (key === 'path' && value.length > 1 && value.every((x) => typeof x === 'string')) add('tokenout', value[value.length - 1], ctx);
      else for (const x of value) add(key, x, ctx);
    } else if (value && typeof value === 'object') {
      const o = value as Record<string, unknown>;
      const own = chainOf(o);
      if (own) chains.add(own);
      const entries = Object.entries(o).map(([k, v]) => [norm(k), v] as const);
      const role = roleOf(key, ctx.role);
      const child: Context = {
        role,
        // `tokenIn: { address }` describes this order's own sale, so it is not an order of its own.
        order: role === 'in' ? ctx.order : { sold: new Set(), parent: ctx.order },
        chain: own ?? ctx.chain,
        selling: ctx.selling || entries.some(([k, v]) => SIDE_KEYS.includes(k) && typeof v === 'string' && v.trim().toLowerCase() === 'sell'),
      };
      for (const [k, v] of entries) {
        if (CHAIN_KEYS.includes(k) || (typeof v === 'string' && PARTY_KEYS.test(k))) continue;
        add(k, v, child);
      }
    }
  }

  const soldByOwnOrder = (c: Candidate): boolean => {
    for (let o: Order | undefined = c.order; o; o = o.parent) if (o.sold.has(c.token.toLowerCase())) return true;
    return false;
  };
  const targets = (cs: Candidate[], maybeSold = false): TradeTarget[] =>
    cs.flatMap((c) =>
      // No chain on the way down to the token: use the ones named elsewhere in the call.
      (c.chain || !chains.size ? [c.chain] : [...chains]).flatMap((ch) => target(c.token, ch, defaultChain)).map((t) => (maybeSold || (soldAnywhere.has(c.token.toLowerCase()) && !out.includes(c)) ? { ...t, maybeSold: true } : t)),
    );
  const unsold = (cs: Candidate[]) => cs.filter((c) => !soldByOwnOrder(c));
  const rest: TradeTarget[] = unread ? [{ chain: 'unsupported', token: UNREAD }] : [];

  if (out.length) {
    // A token with no direction beside an explicit bought one may be the one being sold: a danger
    // verdict then asks instead of blocking.
    const bought = new Set(out.map((c) => c.token.toLowerCase()));
    return [...targets(out), ...targets(unsold(token).filter((c) => !bought.has(c.token.toLowerCase())), true), ...rest];
  }
  for (const cs of [token, contract]) {
    const t = targets(unsold(cs));
    if (t.length) return [...t, ...rest];
  }
  return [...targets(unsold(address)), ...(token.length || contract.length ? [] : targets(to)), ...rest];
}

function target(v: string, chain: ChainRead, defaultChain: Exclude<Chain, 'solana'>): TradeTarget[] {
  if (skip(v)) return [];
  if (isEvm(v)) return [{ chain: chain === 'mainnet' ? 'ethereum' : chain && chain !== 'solana' ? chain : defaultChain, token: v }];
  // A mint on a chain we do not recognise is reported, never dropped; only an EVM chain rules it out.
  if (chain === 'unsupported') return [{ chain, token: v }];
  return chain === undefined || chain === 'solana' || chain === 'mainnet' ? [{ chain: 'solana', token: v }] : [];
}
