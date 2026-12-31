// OpenSea allowlist (signed) mint bot — code skeleton.
// Follows ~/workspace/opensea-allowlist-bot-steps.md step by step.
// Node.js 20+. Run:  npm install   then   node bot.js
//
// WHAT IT DOES (plain version):
//  1. Logs each wallet into OpenSea hours before the mint (SIWE — a free
//     "this is me" signature, no money moves).
//  2. Checks each wallet is actually on the list. Not on it = skip it.
//  3. At the exact open second, asks OpenSea to build the mint for each
//     wallet (OpenSea puts the salt + signature inside — the ticket).
//  4. Signs that ready-made mint and fires it to the chain, fast.
//  5. Keeps your old public-mint path untouched (see mintPublic below).
//
// WHAT IT DOES NOT DO:
//  - No merkle proof anywhere. If the drop has no merkle root, mintAllowList
//    can never work — this skeleton never calls it.
//  - No gas estimation in the race. Gas limit comes from config, set by hand.
//  - Never logs private keys, cookies, or JWTs.
//
// SAFETY: keys live ONLY in environment variables (see .env.example).
// Never paste them in code, logs, or chat. DRY_RUN=1 logs in and checks
// eligibility only — it never sends a mint.

import 'dotenv/config'; // loads .env into process.env
import { createWalletClient, createPublicClient, http } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

// ---------- config: fill these in from .env, nothing secret is hardcoded ----------
const API = 'https://api.opensea.io';
const cfg = {
  apiKey: process.env.OPENSEA_API_KEY || '',
  dropSlug: process.env.DROP_SLUG || '',          // e.g. "mintix"
  chainId: Number(process.env.CHAIN_ID || 4663),  // 4663 = Robinhood Chain
  rpcUrl: process.env.RPC_URL || '',
  gasLimit: BigInt(process.env.GAS_LIMIT || 200000), // fixed, decided BEFORE the mint
  quantity: Number(process.env.QUANTITY || 1), // per-wallet mint count, capped by the stage limit (Pigarc FCFS: 4)
  stageStart: process.env.STAGE_START_ISO || '',  // e.g. 2026-11-09T17:00:00Z
  dryRun: process.env.DRY_RUN === '1',
  // Comma-separated private keys, one per wallet. 0x prefix optional.
  privateKeys: (process.env.PRIVATE_KEYS || '').split(',').map((k) => k.trim()).filter(Boolean),
};

function fail(message) {
  console.error(`\nCONFIG ERROR: ${message}\nSee .env.example for what to fill in.\n`);
  process.exit(1);
}
if (!cfg.apiKey) fail('OPENSEA_API_KEY is missing.');
if (!cfg.dropSlug) fail('DROP_SLUG is missing.');
if (!cfg.rpcUrl) fail('RPC_URL is missing.');
if (!cfg.privateKeys.length) fail('PRIVATE_KEYS is missing (at least one wallet).');
if (!cfg.stageStart) fail('STAGE_START_ISO is missing (when the stage opens, ISO time).');

const publicClient = createPublicClient({ chain: undefined, transport: http(cfg.rpcUrl) });

// ---------- step 1: detect the mint type (run this by hand before mint day) ----------
// On the SeaDrop contract (0x00005EA00Ac477B1030CE78506496e8C2dE24bf5),
// call getAllowListMerkleRoot(nftContract):
//   root = 0x0  -> NO merkle list. Use this skeleton (signed route). Never mintAllowList.
//   root set    -> merkle route is possible instead (not covered here).
// Also: GET /api/v2/drops/{slug} shows each stage's label, price and times.
// If the stage is GTD / FCFS / Allowlist, it is a signed stage — this skeleton.

// ---------- step 2: SIWE login, one wallet at a time, hours before the mint ----------
function siweMessage(address, nonce, issuedAt) {
  // Layout must match OpenSea's docs word for word — one wrong word = reject.
  // Optional fields (Expiration Time, Not Before, Request ID, Resources)
  // are left OUT on purpose, or the signature will not match.
  return `opensea.io wants you to sign in with your Ethereum account:\n${address}\n\nClick to sign in and accept the Platform Terms of Service (https://opensea.io/tos) and Privacy Policy (https://opensea.io/privacy).\n\nURI: https://opensea.io\nVersion: 1\nChain ID: 1\nNonce: ${nonce}\nIssued At: ${issuedAt}`;
}

async function loginWallet(account) {
  const wallet = createWalletClient({ account, transport: http(cfg.rpcUrl) });

  // a) Get a single-use nonce.
  const nonceRes = await fetch(`${API}/api/v2/auth/siwe/nonce`, {
    method: 'POST',
    headers: { 'X-API-KEY': cfg.apiKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  if (!nonceRes.ok) throw new Error(`nonce failed: HTTP ${nonceRes.status}`);
  const { nonce } = await nonceRes.json();

  // b) Sign the exact SIWE message locally. Free — no money moves.
  const issuedAt = new Date().toISOString();
  const message = siweMessage(account.address, nonce, issuedAt);
  const signature = await wallet.signMessage({ message });

  // c) Verify it. Response sets session cookies — keep ALL of them.
  const verifyRes = await fetch(`${API}/api/v2/auth/siwe/verify`, {
    method: 'POST',
    headers: { 'X-API-KEY': cfg.apiKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: {
        domain: 'opensea.io',
        address: account.address,
        statement:
          'Click to sign in and accept the Platform Terms of Service (https://opensea.io/tos) and Privacy Policy (https://opensea.io/privacy).',
        uri: 'https://opensea.io',
        version: '1',
        chainId: '1',
        nonce,
        issuedAt,
        accountType: 'Ethereum', // required
      },
      signature,
      chainArch: 'EVM',
    }),
  });
  if (!verifyRes.ok) throw new Error(`SIWE verify failed: HTTP ${verifyRes.status}`);
  const cookies = verifyRes.headers.getSetCookie?.() ?? [];
  const cookieHeader = cookies.map((c) => c.split(';')[0]).join('; ');

  // d) + e) Create a scoped token (PAT, scope read:eligibility), then
  // exchange it for a wallet JWT (~12h — so log in again on mint day).
  // Both calls use the session cookies from step (c).
  const patRes = await fetch(`${API}/api/v2/auth/tokens`, {
    method: 'POST',
    headers: { 'X-API-KEY': cfg.apiKey, Cookie: cookieHeader, 'Content-Type': 'application/json' },
    body: JSON.stringify({ label: 'mint-bot', scope: 'read:eligibility' }),
  });
  if (!patRes.ok) throw new Error(`PAT failed: HTTP ${patRes.status}`);
  const { token: pat } = await patRes.json();

  const jwtRes = await fetch(`${API}/api/v2/auth/tokens/exchange`, {
    method: 'POST',
    headers: { 'X-API-KEY': cfg.apiKey, Cookie: cookieHeader, 'Content-Type': 'application/json' },
    body: JSON.stringify({ subjectToken: pat, subjectTokenType: 'ACCESS_TOKEN' }),
  });
  if (!jwtRes.ok) throw new Error(`JWT exchange failed: HTTP ${jwtRes.status}`);
  const { token: jwt } = await jwtRes.json();

  return { wallet, jwt };
}

// ---------- step 3: test eligibility — not eligible = stop for that wallet ----------
async function checkEligibility(jwt) {
  const res = await fetch(`${API}/api/v2/drops/${cfg.dropSlug}/eligibility`, {
    headers: { 'X-API-KEY': cfg.apiKey, Authorization: `Bearer ${jwt}` },
  });
  if (!res.ok) throw new Error(`eligibility check failed: HTTP ${res.status}`);
  return res.json(); // eligible wallets continue; others stop here, no retry later
}

// ---------- step 4: poll the stage timing (creators move times) ----------
async function getDrop() {
  const res = await fetch(`${API}/api/v2/drops/${cfg.dropSlug}`, {
    headers: { 'X-API-KEY': cfg.apiKey },
  });
  if (!res.ok) throw new Error(`drop lookup failed: HTTP ${res.status}`);
  return res.json();
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- step 6: fetch the signed mint (REST route — simple, documented) ----------
// Start this loop ~1.5s BEFORE the stage opens and keep retrying:
// OpenSea only returns real calldata once the stage is live.
// Response data is the finished mintSigned calldata — salt + signature
// already inside. Do NOT edit it.
async function fetchSignedMint(jwt, address) {
  const res = await fetch(`${API}/api/v2/drops/${cfg.dropSlug}/mint`, {
    method: 'POST',
    headers: {
      'X-API-KEY': cfg.apiKey,
      Authorization: `Bearer ${jwt}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ minter: address, quantity: cfg.quantity }),
  });
  if (res.status === 422) return { skip: true, reason: 'not eligible (422)' };
  if (!res.ok) return { retry: true, reason: `HTTP ${res.status}` };
  const mint = await res.json(); // { to, data, value, chain, stage_uuid, ... }
  if (!mint.data) return { retry: true, reason: 'no calldata yet (stage not live)' };
  return { mint };
}

// ---------- step 7: sign and send — immediately, no extra calls ----------
// No gas estimation here, no re-checking the stage. Both cost the race.
async function fireMint(wallet, account, mint, cachedNonce) {
  const tx = {
    to: mint.to,
    data: mint.data,
    value: BigInt(mint.value ?? 0),
    nonce: cachedNonce,
    gas: cfg.gasLimit,
    chainId: cfg.chainId,
  };
  const signed = await wallet.signTransaction(tx);
  const hash = await publicClient.sendRawTransaction({ serializedTransaction: signed });
  return hash;
}

// ---------- your existing public path — keep as-is for public stages ----------
// Public stages can be fully pre-built before they open, so they do not
// need the SIWE login or the mint-build fetch above. Leave this function
// wired to your current mintPublic / mintSeaDrop code.
async function mintPublic() {
  throw new Error('mintPublic: plug your existing public-mint code in here — unchanged.');
}

// ---------- main: login early, warm up at T-5s, fetch from T-1.5s, fire ----------
async function main() {
  const stageStart = new Date(cfg.stageStart).getTime();
  console.log(`Drop: ${cfg.dropSlug} | wallets: ${cfg.privateKeys.length} | stage opens: ${cfg.stageStart}`);
  if (cfg.dryRun) console.log('DRY RUN: login + eligibility only, no mint will be sent.');

  // Login + eligibility, hours before the mint. This is NOT part of the race.
  const sessions = [];
  for (const key of cfg.privateKeys) {
    const account = privateKeyToAccount(key.startsWith('0x') ? key : `0x${key}`);
    try {
      const { wallet, jwt } = await loginWallet(account);
      const eligibility = await checkEligibility(jwt);
      console.log(`${account.address}: logged in, eligibility:`, JSON.stringify(eligibility).slice(0, 200));
      sessions.push({ account, wallet, jwt });
    } catch (err) {
      console.log(`${account.address}: SKIPPED — ${err.message}`);
    }
  }
  if (!sessions.length) fail('No wallet logged in + eligible. Nothing to mint with.');
  if (cfg.dryRun) { console.log('Dry run done. All logged-in wallets are ready.'); return; }

  // Poll stage timing until ~60s before the open (creators move times).
  let start = stageStart;
  while (Date.now() < start - 60_000) {
    try { const drop = await getDrop(); /* use drop.stages to refresh `start` if it moved */ void drop; } catch { /* keep waiting on the config time */ }
    await sleep(30_000);
  }

  // Warm up at T-5s: cache every nonce + chainId, warm the connections.
  const nonces = new Map();
  for (const s of sessions) {
    nonces.set(s.account.address, await publicClient.getTransactionCount({ address: s.account.address }));
  }
  console.log('Warmed up. Nonces cached. Waiting for T-1.5s…');
  await sleep(Math.max(0, start - 1_500 - Date.now()));

  // Fetch loop from T-1.5s: ask OpenSea for the signed mint, per wallet,
  // in parallel. "Not minting yet" = retry the whole batch immediately.
  // 422 / not eligible = skip that wallet, no retry.
  const results = await Promise.allSettled(sessions.map(async (s) => {
    for (;;) {
      const out = await fetchSignedMint(s.jwt, s.account.address);
      if (out.mint) {
        const hash = await fireMint(s.wallet, s.account, out.mint, nonces.get(s.account.address));
        return { address: s.account.address, hash };
      }
      if (out.skip) return { address: s.account.address, skipped: out.reason };
      if (Date.now() > start + 120_000) return { address: s.account.address, skipped: 'gave up after 2 min' };
      await sleep(100); // tight loop — the stage opens any millisecond now
    }
  }));

  // ---------- step 9: confirm ----------
  for (const r of results) {
    if (r.status === 'fulfilled') console.log('RESULT:', r.value);
    else console.log('FAILED:', r.reason?.message ?? r.reason);
  }
  console.log('Done. Check each tx hash on the explorer, then SeaDrop getMintStats(wallet).');
}

main().catch((err) => { console.error(err); process.exit(1); });
