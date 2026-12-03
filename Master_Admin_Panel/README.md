This is a [Next.js](https://nextjs.org) project bootstrapped with [`create-next-app`](https://nextjs.org/docs/app/api-reference/cli/create-next-app).

## Getting Started

First, run the development server:

```bash
npm run dev
# or
yarn dev
# or
pnpm dev
# or
bun dev
```

Open [http://localhost:3000](http://localhost:3000) with your browser to see the result.

You can start editing the page by modifying `app/page.tsx`. The page auto-updates as you edit the file.

This project uses [`next/font`](https://nextjs.org/docs/app/building-your-application/optimizing/fonts) to automatically optimize and load [Geist](https://vercel.com/font), a new font family for Vercel.

## Learn More

To learn more about Next.js, take a look at the following resources:

- [Next.js Documentation](https://nextjs.org/docs) - learn about Next.js features and API.
- [Learn Next.js](https://nextjs.org/learn) - an interactive Next.js tutorial.

You can check out [the Next.js GitHub repository](https://github.com/vercel/next.js) - your feedback and contributions are welcome!

## Deploy on Vercel

The easiest way to deploy your Next.js app is to use the [Vercel Platform](https://vercel.com/new?utm_medium=default-template&filter=next.js&utm_source=create-next-app&utm_campaign=create-next-app-readme) from the creators of Next.js.

Check out our [Next.js deployment documentation](https://nextjs.org/docs/app/building-your-application/deploying) for more details.

## Security configuration (required)

* `MASTER_SESSION_SECRET` (server-only, ≥32 random chars; `openssl rand -hex 32`) signs the `cicada_master_session` HS256 JWT. `middleware.ts` verifies signature, `iss`, `aud` and `exp` with Web Crypto and fails closed if it is unset.
* All `/api/*` routes require a valid session except `/api/auth/{challenge,verify,status,logout}`; `/api/v1/gateway/heartbeat` additionally accepts `X-Gateway-Secret` (= `GATEWAY_INTERNAL_KEY`).
* Pairing challenges are single-use: `verify` atomically claims the challenge, `status` redeems it exactly once and issues the cookie.
* ML-DSA-65 signatures are verified (OpenSSL 3.5+ in Node, or an external verifier at `PQC_VERIFIER_URL`). Devices enrolled with an ML-DSA key — or when `CICADA_ENFORCE_PQC=true` — are rejected if the PQC signature cannot be verified.
* Run `npm run test:session` for the session-token unit tests.
