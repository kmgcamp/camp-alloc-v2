# CampAlloc v2 — Local Development Guide

## Branch overview

| Branch    | Purpose                  | Dev port | Default Worker URL          |
|-----------|--------------------------|----------|-----------------------------|
| `develop` | All new work goes here   | 3000     | `http://localhost:8787`     |
| `staging` | QA before hitting main   | 3001     | `http://localhost:8788`     |
| `main`    | Production               | —        | deployed Cloudflare Worker  |

**Never commit directly to `main`.**  
Flow: `develop` → PR → `staging` → PR → `main`

---

## Quick start (Node 18+ required, no npm install needed)

### 1 — Start the frontend dev server

```bash
# make sure you are on the right branch first
git checkout develop    # or staging

node dev-server.js
# → http://localhost:3000  (develop)
# → http://localhost:3001  (staging)
```

The server:
- **Injects** the correct `WORKER_URL` for your branch automatically
- **Live-reloads** the browser tab whenever you save `index.html`,
  `test.html`, or `workers/worker.js` — no manual refresh needed

### 2 — Start the Cloudflare Worker backend (optional)

Open a second terminal:

```bash
# develop worker (port 8787)
npx wrangler dev --port 8787

# OR staging worker (port 8788)
npx wrangler dev --port 8788
```

> First time? Install Wrangler: `npm install -g wrangler` then `wrangler login`

---

## npm shortcuts (identical to the node commands above)

```bash
npm run dev              # frontend dev server
npm run worker           # backend Worker on port 8787
npm run worker:staging   # backend Worker on port 8788
npm run deploy           # deploy Worker to Cloudflare production
npm run db:migrate       # apply D1 migrations (remote)
```

---

## Override the Worker URL without editing tracked files

```bash
cp .env.local.example .env.local
# edit .env.local — this file is gitignored
# WORKER_URL=https://my-deployed-staging.workers.dev
```

Priority order (highest wins):
1. `WORKER_URL` environment variable
2. `.env.local`
3. `.env.<branch>` (e.g. `.env.develop`)
4. `.env`
5. built-in branch default

---

## Typical day-to-day workflow

```bash
# 1. start on develop, pull latest
git checkout develop && git pull

# 2. code — dev server live-reloads on every save
node dev-server.js &          # background, or use a second terminal

# 3. commit your changes
git add . && git commit -m "feat: your change"
git push origin develop

# 4. ready to QA → merge develop into staging
git checkout staging
git merge develop
git push origin staging
# → opens a PR preview at https://kmgcamp.github.io/camp-alloc-v2/previews/pr-N/

# 5. QA passes → open PR: staging → main on GitHub
```
