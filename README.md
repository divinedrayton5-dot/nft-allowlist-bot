# NFT Allowlist Mint Bot

A Node.js bot for OpenSea allowlist mints. It logs each wallet in before the stage opens, checks eligibility, then at the open second requests the signed mint ticket from OpenSea and fires the mint fast.

## How it works

1. Log each wallet into OpenSea before the mint with a free login signature.
2. Check each wallet is on the allowlist. Not on it, skip it.
3. At the exact stage open time, ask OpenSea to build the mint. OpenSea puts the ticket, salt plus signature, inside.
4. Sign and send fast. Gas is set by hand in advance, no gas check in the race.
5. A public mint path is included as a fallback.

## Run it

```bash
npm install
cp .env.example .env
npm start
```

First run with `DRY_RUN=1`, the default. It logs in and checks eligibility only. No mint is sent.

## Config

See `.env.example`. You need an OpenSea API key, the drop slug, chain ID, a fast RPC, stage open time, and wallet private keys. Keys live only in `.env`, never in code or logs.

## Hard limits

- Wallet not on the list means OpenSea will not sign. No mint.
- OpenSea will not sign before the stage opens. Only the login can be early.
- One ticket equals one wallet equals one stage. Nothing is reusable.

Built by James. CompTIA Security+ holder, bug bounty researcher, crypto builder.
