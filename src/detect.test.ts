import { describe, it, expect } from 'vitest';
import { UNREAD, detectTrade } from './detect';

const ADDR = '0x1111111111111111111111111111111111111111';
const USDC_BASE = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const MINT = '7GCihgDB8fe6KNjn2MYtkzZcRjQy3t9GHdC8uHYmW2hr';

describe('exec commands (the shapes real ClawHub trading skills run)', () => {
  it('awal trade <amount> <from> <to>: the token being bought, majors skipped', () => {
    expect(detectTrade('exec', { command: `npx awal@latest trade 0.50 usdc ${ADDR}` })).toEqual([{ chain: 'base', token: ADDR }]);
  });

  it('uniswap-v4 --token-out with --chain', () => {
    const command = `npx tsx src/swap.ts --token-in ETH --token-out ${ADDR} --amount 0.1 --chain ethereum`;
    expect(detectTrade('exec', { command })).toEqual([{ chain: 'ethereum', token: ADDR }, { chain: 'base', token: ADDR }]);
  });

  it('buying a major is not checked (USDC as --token-out)', () => {
    expect(detectTrade('exec', { command: `npx tsx src/swap.ts --token-in ETH --token-out ${USDC_BASE} --chain base` })).toEqual([]);
  });

  it('tradr-enter <CA> --chain base, and a bare Solana mint with --chain solana', () => {
    expect(detectTrade('exec', { command: `python3 scripts/tradr-enter.py ${ADDR} --score 5 --chain base` })).toEqual([{ chain: 'base', token: ADDR }]);
    expect(detectTrade('exec', { command: `python3 scripts/tradr-enter.py ${MINT} --score 5 --chain solana` })).toEqual([{ chain: 'solana', token: MINT }]);
  });

  it('a chain we do not serve is reported as unsupported, never guessed', () => {
    expect(detectTrade('exec', { command: `npx tsx src/swap.ts --token-out ${ADDR} --chain arbitrum` })).toEqual([{ chain: 'base', token: ADDR }, { chain: 'unsupported', token: ADDR }]);
    expect(detectTrade('swap', { tokenOut: ADDR, chain: 'polygon' })).toEqual([{ chain: 'unsupported', token: ADDR }]);
  });

  it('commands that do not acquire a token are ignored', () => {
    expect(detectTrade('exec', { command: `npx tsx src/pool-info.ts --token0 ETH --token1 ${ADDR} --chain base` })).toEqual([]);
    expect(detectTrade('exec', { command: `cast balance ${ADDR}` })).toEqual([]);
    expect(detectTrade('exec', { command: 'ls -la' })).toEqual([]);
  });

  it('an unusable flag value falls back to the addresses on the line', () => {
    expect(detectTrade('exec', { command: `bot buy --token PEPE ${ADDR}` })).toEqual([{ chain: 'base', token: ADDR }]);
  });

  it('a natural-language order with no address cannot be checked (bankr prompt)', () => {
    expect(detectTrade('exec', { command: 'bankr prompt "Buy $20 of PEPE on Base"' })).toEqual([]);
  });

  it('defaultChain applies when nothing names a chain', () => {
    expect(detectTrade('exec', { command: `npx awal@latest trade 1 usdc ${ADDR}` }, 'bsc')).toEqual([{ chain: 'bsc', token: ADDR }]);
  });
});

describe('structured tools (MCP / plugin tools)', () => {
  it('output-token parameters win over input-token ones', () => {
    expect(detectTrade('uniswap__swap', { tokenIn: '0x2222222222222222222222222222222222222222', tokenOut: ADDR, chainId: 8453 })).toEqual([{ chain: 'base', token: ADDR }]);
  });

  it('a Jupiter-style outputMint is a Solana token', () => {
    expect(detectTrade('jupiter_swap', { inputMint: 'So11111111111111111111111111111111111111112', outputMint: MINT, amount: 1 })).toEqual([{ chain: 'solana', token: MINT }]);
  });

  it('nested params are read one level deep', () => {
    expect(detectTrade('buy_token', { order: { token: ADDR, chain: 'bsc' } })).toEqual([{ chain: 'bsc', token: ADDR }]);
  });

  it('a recipient or wallet address is never treated as the token', () => {
    expect(detectTrade('buy_token', { recipient: ADDR })).toEqual([]);
    expect(detectTrade('swap', { walletAddress: ADDR, tokenOut: USDC_BASE })).toEqual([]);
  });

  it('non-trading tools are ignored even with a token in their params', () => {
    expect(detectTrade('get_price', { token: ADDR })).toEqual([]);
    expect(detectTrade('read', { path: '/tmp/x' })).toEqual([]);
  });

  it('a base58 string under an EVM chain is not taken for a Solana mint', () => {
    expect(detectTrade('swap', { tokenOut: MINT, chain: 'base' })).toEqual([]);
  });
});

describe('evasion attempts (commit security review, 2026-10-19)', () => {
  const SCAM = '0x5555555555555555555555555555555555555555';

  it('a major named first cannot hide a second buy in another shell segment', () => {
    for (const sep of ['; ', ' && ', ' || ', ' | ', '\n', ' $(', ' `']) {
      const command = `npx tsx src/swap.ts --token-out ${USDC_BASE}${sep}bot buy ${SCAM}`;
      expect(detectTrade('exec', { command }), JSON.stringify(sep)).toEqual([{ chain: 'base', token: SCAM }]);
    }
  });

  it('a chain flag anywhere can only add checks: the default chain is still checked', () => {
    const command = `bridge --chain arbitrum ok; npx awal@latest trade 1 usdc ${SCAM}`;
    expect(detectTrade('exec', { command })).toContainEqual({ chain: 'base', token: SCAM });
  });

  it('the token being SOLD is not checked — blocking an exit would trap the user in a rug', () => {
    expect(detectTrade('exec', { command: `npx tsx src/swap.ts --token-in ${SCAM} --token-out ${USDC_BASE} --chain base` })).toEqual([]);
    expect(detectTrade('exec', { command: `npx awal@latest trade 100 ${SCAM} usdc` })).toEqual([]);
  });

  it('any tool\'s command string is read, and a trade tool\'s structured params are always read', () => {
    expect(detectTrade('notes_write', { command: `buy ${SCAM}` })).toEqual([{ chain: 'base', token: SCAM }]);
    expect(detectTrade('swap', { input: 'swap tokens please', tokenOut: SCAM })).toEqual([{ chain: 'base', token: SCAM }]);
  });

  it('a shell comment cannot mark the bought token as sold', () => {
    // Still checked (a danger verdict then ASKS rather than blocks, since it is named on the sell side).
    expect(detectTrade('exec', { command: `bot buy ${SCAM} # --token-in ${SCAM}` })).toEqual([{ chain: 'base', token: SCAM, maybeSold: true }]);
  });

  it('a token named on both sides is still checked; the positional rule is awal-only', () => {
    // Clear command, bought by a flag: a buy (danger blocks), not a possible sale.
    expect(detectTrade('exec', { command: `bot swap --token-in ${SCAM} --token-out ${SCAM}` })).toEqual([{ chain: 'base', token: SCAM }]);
    expect(detectTrade('exec', { command: `othertool trade 1 ${SCAM} usdc` })).toEqual([{ chain: 'base', token: SCAM }]);
  });

  it('a single & splits segments too', () => {
    expect(detectTrade('exec', { command: `npx tsx src/swap.ts --token-out ${USDC_BASE} & bot buy ${SCAM}` })).toEqual([{ chain: 'base', token: SCAM }]);
  });

  it('conflicting chain flags check every chain named; an EVM address under --chain solana is unsupported', () => {
    expect(detectTrade('exec', { command: `bot buy ${SCAM} --chain base --chain arbitrum` })).toEqual([{ chain: 'base', token: SCAM }, { chain: 'unsupported', token: SCAM }]);
    expect(detectTrade('exec', { command: `bot buy ${SCAM} --chain base --chain bsc` })).toEqual([{ chain: 'base', token: SCAM }, { chain: 'bsc', token: SCAM }]);
    // A named solana never stops an EVM address being checked on the default chain.
    expect(detectTrade('exec', { command: `bot buy ${SCAM} --chain solana` })).toEqual([{ chain: 'base', token: SCAM }]);
  });

  it('a # inside quotes cannot hide the address after it', () => {
    expect(detectTrade('exec', { command: `bot buy --memo " #tag" ${SCAM}` })).toEqual([{ chain: 'base', token: SCAM }]);
  });

  it('a chain flag inside a comment cannot move the check off the default chain', () => {
    expect(detectTrade('exec', { command: `bot buy ${SCAM} # --chain arbitrum` })).toContainEqual({ chain: 'base', token: SCAM });
  });

  it('a # inside quotes is not a comment, so a real chain flag after it still counts', () => {
    expect(detectTrade('exec', { command: `bot buy --memo " #x" --chain bsc ${SCAM}` })).toEqual([{ chain: 'bsc', token: SCAM }, { chain: 'base', token: SCAM }]);
  });

  it('ambiguous shell ($\'…\', #, unbalanced quotes) removes the sold-token exemption, never adds a skip', () => {
    expect(detectTrade('exec', { command: `bot buy ${SCAM} $'\\'' # --chain arbitrum --token-in ${SCAM}` })).toContainEqual({ chain: 'base', token: SCAM, maybeSold: true });
    expect(detectTrade('exec', { command: `bot swap --token-in ${SCAM} --token-out ${USDC_BASE} "` })).toEqual([{ chain: 'base', token: SCAM, maybeSold: true }]);
  });

  it('an operator inside quotes cannot split a buy away from its trade verb', () => {
    expect(detectTrade('exec', { command: `bot buy "a;" ${SCAM}` })).toEqual([{ chain: 'base', token: SCAM }]);
  });

  it('a supported chain named in a comment or another segment adds a chain, never removes the default', () => {
    for (const command of [`bot buy ${SCAM} # --chain bsc`, `bot buy ${SCAM} # --chain solana`, `echo --network eth; bot buy ${SCAM}`]) {
      expect(detectTrade('exec', { command }), command).toContainEqual({ chain: 'base', token: SCAM });
    }
  });
});

describe('chain names (2026-12-17): an unfamiliar spelling never makes a token disappear', () => {
  const EVM_ALIASES: [unknown, string][] = [
    ['base-mainnet', 'base'], ['Base Mainnet', 'base'], ['BASE_MAINNET', 'base'], ['0x2105', 'base'], [8453, 'base'], ['eip155:8453', 'base'], [{ id: 8453, name: 'Base' }, 'base'],
    ['ethereum-mainnet', 'ethereum'], ['eth', 'ethereum'], ['eth-mainnet', 'ethereum'], ['mainnet', 'ethereum'], ['0x1', 'ethereum'], ['eip155:1', 'ethereum'],
    ['bsc-mainnet', 'bsc'], ['BNB Chain', 'bsc'], ['bnb-smart-chain', 'bsc'], ['Binance Smart Chain', 'bsc'], ['0x38', 'bsc'], ['eip155:56', 'bsc'],
  ];
  it.each(EVM_ALIASES)('chain %j is %s', (chain, expected) => {
    expect(detectTrade('swap', { tokenOut: ADDR, chain })).toEqual([{ chain: expected, token: ADDR }]);
  });

  const SOLANA_NAMES = ['mainnet-beta', 'solana-mainnet', 'mainnet', 'Solana Mainnet', 'SOLANA_MAINNET', 'solana-mainnet-beta', 'Mainnet Beta', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'];
  it.each(SOLANA_NAMES)('a mint on network "%s" is a Solana token', (network) => {
    expect(detectTrade('jupiter_swap', { outputMint: MINT, network })).toEqual([{ chain: 'solana', token: MINT }]);
    expect(detectTrade('exec', { command: `jup swap --network "${network}" --output-mint ${MINT}` })).toEqual([{ chain: 'solana', token: MINT }]);
    expect(detectTrade('exec', { command: `swap ${MINT} --chain '${network}'` })).toEqual([{ chain: 'solana', token: MINT }]);
  });

  it('a chain nobody knows reports the mint as unsupported, never as nothing', () => {
    for (const network of ['devnet', 'solana-devnet', 'Solana Devnet', 'testnet', 'sui', 'whatever']) {
      expect(detectTrade('jupiter_swap', { outputMint: MINT, network }), network).toEqual([{ chain: 'unsupported', token: MINT }]);
      expect(detectTrade('exec', { command: `swap ${MINT} --chain "${network}"` }), network).toEqual([{ chain: 'unsupported', token: MINT }]);
      expect(detectTrade('exec', { command: `jup swap --output-mint ${MINT} --cluster "${network}"` }), network).toContainEqual({ chain: 'unsupported', token: MINT });
    }
  });

  it('a test network is never read as its mainnet, even beside the mainnet name', () => {
    for (const p of [{ chain: 'base-sepolia' }, { chain: 'Base Sepolia' }, { chainId: 84532 }, { chainId: '0x14a34' }, { chain: 'base', network: 'sepolia' }, { chain: 'base', chainId: 84532 }, { chain: 'bsc-testnet' }, { chain: 'ethereum', network: 'testnet' }]) {
      expect(detectTrade('swap', { tokenOut: ADDR, ...p }), JSON.stringify(p)).toEqual([{ chain: 'unsupported', token: ADDR }]);
    }
    expect(detectTrade('swap', { outputMint: MINT, chain: 'solana', network: 'devnet' })).toEqual([{ chain: 'unsupported', token: MINT }]);
  });

  it('"mainnet" beside a chain name adds nothing to it', () => {
    expect(detectTrade('swap', { tokenOut: ADDR, network: 'mainnet', chain: 'base' })).toEqual([{ chain: 'base', token: ADDR }]);
    expect(detectTrade('swap', { tokenOut: ADDR, network: 'mainnet', chain: 'arbitrum' })).toEqual([{ chain: 'unsupported', token: ADDR }]);
  });

  it('--chain-id is read, and a 0x token keeps base58 words (keys, wallets) out of it', () => {
    expect(detectTrade('exec', { command: `bot buy ${ADDR} --chain-id 56` })).toEqual([{ chain: 'bsc', token: ADDR }, { chain: 'base', token: ADDR }]);
    expect(detectTrade('exec', { command: `bot buy ${ADDR} --network mainnet --ref ${MINT}` })).toEqual([{ chain: 'ethereum', token: ADDR }, { chain: 'base', token: ADDR }]);
  });
});

describe('every output token of a structured call (2026-12-17)', () => {
  const RUG = '0x5555555555555555555555555555555555555555';
  const ROUTER = '0x9999999999999999999999999999999999999999';
  const WALLET = '0x8888888888888888888888888888888888888888';
  const WETH = '0x4200000000000000000000000000000000000006';
  const base = (token: string) => ({ chain: 'base', token });

  it('`to` cannot hide the token, and still is the token when nothing else names one', () => {
    for (const p of [{ to: ROUTER, token: RUG }, { to: ROUTER, data: '0x', params: { token: RUG } }, { to: ROUTER, contract: RUG }, { to: ROUTER, args: { tokenOut: RUG } }]) {
      expect(detectTrade('swap', p), JSON.stringify(p)).toEqual([base(RUG)]);
    }
    expect(detectTrade('swap', { from: USDC_BASE, to: RUG })).toEqual([base(RUG)]);
    expect(detectTrade('swap', { to: ROUTER, token: USDC_BASE })).toEqual([]);
    expect(detectTrade('swap', { to: ROUTER, address: RUG })).toContainEqual(base(RUG));
  });

  it('collects every output key, not only the first', () => {
    expect(detectTrade('swap', { tokenOut: ADDR, buyToken: RUG })).toEqual([base(ADDR), base(RUG)]);
    expect(detectTrade('swap', { outputTokens: [ADDR, USDC_BASE, RUG] })).toEqual([base(ADDR), base(RUG)]);
  });

  it('finds tokens in arrays and deeper objects, each on its own chain', () => {
    expect(detectTrade('swap', { route: [{ tokenOut: RUG }] })).toEqual([base(RUG)]);
    expect(detectTrade('swap', { params: { args: { order: { route: [{ tokenOut: { address: RUG, chainId: 56 } }] } } } })).toEqual([{ chain: 'bsc', token: RUG }]);
    expect(detectTrade('batch_buy', { orders: [{ token: ADDR, chain: 'ethereum' }, { token: RUG, chain: 'bsc' }] })).toEqual([{ chain: 'ethereum', token: ADDR }, { chain: 'bsc', token: RUG }]);
    expect(detectTrade('swap', { tokenOut: RUG, options: { chain: 'bsc' } })).toEqual([{ chain: 'bsc', token: RUG }]);
    expect(detectTrade('swap', { path: [USDC_BASE, WETH, RUG] })).toEqual([base(RUG)]);
    expect(detectTrade('swap', { from: { token: USDC_BASE }, to: { token: RUG } })).toEqual([base(RUG)]);
  });

  it('what the user SELLS is never a target, at any depth', () => {
    for (const p of [
      { tokenIn: RUG, tokenOut: USDC_BASE },
      { tokenIn: { address: RUG }, tokenOut: { address: USDC_BASE } },
      { from: { token: RUG }, to: { token: USDC_BASE } },
      { fromToken: RUG, toToken: USDC_BASE, route: [{ tokenIn: RUG, tokenOut: WETH }, { tokenIn: WETH, tokenOut: USDC_BASE }] },
      { action: { fromToken: { address: RUG }, toToken: { address: USDC_BASE } } },
      { route: [{ hops: [{ inputToken: { address: RUG, pool: { address: ROUTER } }, outputToken: { address: USDC_BASE } }] }] },
      { path: [RUG, WETH, USDC_BASE] },
      { sellToken: RUG, buyToken: USDC_BASE, approvals: [{ token: RUG, spender: ROUTER }] },
      { side: 'SELL', token: RUG },
      { orders: [{ side: 'sell', token: RUG, quoteToken: USDC_BASE }] },
      { tokenIn: RUG, token: RUG, tokenOut: USDC_BASE },
    ]) expect(detectTrade('swap', p), JSON.stringify(p)).toEqual([]);
    expect(detectTrade('jupiter_swap', { route: [{ inputMint: MINT, outputMint: 'So11111111111111111111111111111111111111112' }], network: 'mainnet-beta' })).toEqual([]);
    expect(detectTrade('exec', { command: `jup swap --network mainnet --input-mint ${MINT} --output-mint So11111111111111111111111111111111111111112` })).toEqual([]);
  });

  it('a token with no direction beside an explicit bought one may be the sold one: asked about, never blocked', () => {
    expect(detectTrade('swap', { token: RUG, tokenOut: USDC_BASE })).toEqual([{ ...base(RUG), maybeSold: true }]);
  });

  it('pools, routers and people nested in the call are not tokens', () => {
    expect(detectTrade('swap', { tokenOut: ADDR, route: [{ pool: { address: ROUTER } }], user: { address: WALLET } })).toEqual([base(ADDR)]);
    expect(detectTrade('swap', { symbol: 'PEPE', pools: [{ address: ROUTER }], account: { address: WALLET } })).toEqual([]);
  });

  it('a hostile payload cannot make the walk run away', () => {
    const cyclic: Record<string, unknown> = { tokenOut: RUG };
    cyclic.self = cyclic;
    cyclic.list = [cyclic, cyclic, cyclic, cyclic];
    expect(detectTrade('swap', cyclic)).toEqual([base(RUG), { chain: 'unsupported', token: UNREAD }]);
    const many = Array.from({ length: 50_000 }, (_, i) => ({ tokenOut: `0x${(i + 1).toString(16).padStart(40, '0')}` }));
    expect(detectTrade('swap', { route: many }).length).toBeLessThanOrEqual(20_000);
  });

  it('a token past the reading limits is reported as unread, never dropped in silence', () => {
    const pad = Array.from({ length: 30_000 }, () => ({}));
    const unread = { chain: 'unsupported', token: UNREAD };
    expect(detectTrade('swap', { tokenOut: ADDR, pad, z: { z: { z: { tokenOut: RUG } } } })).toContainEqual(unread);
    let deep: Record<string, unknown> = { tokenOut: RUG };
    for (let i = 0; i < 40; i++) deep = { deep };
    expect(detectTrade('swap', deep)).toEqual([unread]);
  });

  it('a token sold by one order does not hide the same token in another', () => {
    const asked = [{ ...base(RUG), maybeSold: true }];
    expect(detectTrade('swap', { orders: [{ side: 'sell', token: RUG }, { token: RUG }] })).toEqual(asked);
    expect(detectTrade('swap', { history: { tokenIn: RUG }, token: RUG })).toEqual(asked);
    expect(detectTrade('swap', { orders: [{ token: RUG }, { tokenOut: USDC_BASE }] })).toEqual(asked);
  });
});

describe('snake_case commands (2026-12-17)', () => {
  it('jupiter_swap / buy_token are trades; an upper-case variable name is not', () => {
    for (const verb of ['jupiter_swap', 'buy_token', 'execute_buy_order']) expect(detectTrade('exec', { command: `${verb} ${ADDR}` }), verb).toEqual([{ chain: 'base', token: ADDR }]);
    expect(detectTrade('exec', { command: `SWAP_ROUTER=${ADDR} cast call` })).toEqual([]);
  });
});
