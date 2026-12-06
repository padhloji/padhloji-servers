# PadhloJi Servers: Cloudflare Worker

Visitors must pass a Turnstile CAPTCHA before they can see any server link or status.
Uptime monitors, scrapers and bots only ever see the "Quick check" screen.

## Deploy (GitHub + Cloudflare dashboard, no terminal)

### 1. Upload to GitHub
Upload the **contents** of this folder to the root of a new GitHub repo, so `wrangler.jsonc`, `src/` and `public/` sit at the top level (not inside another folder).

### 2. Connect it in Cloudflare
1. Dashboard → **Workers & Pages** → **Create** → **Import a repository** → pick your repo.
2. **Worker name: `padhloji-servers`** (it must match the `name` in `wrangler.jsonc`, otherwise the build fails).
3. Leave the build command empty, keep the default deploy command (`npx wrangler deploy`), click **Deploy**.

The first deploy works but the site will say "Not configured yet". That's expected: finish steps 3 and 4.

### 3. Create the CAPTCHA
1. Dashboard → **Turnstile** → **Add widget**.
2. **Hostname:** your Worker address, shown on the Worker's page, like `padhloji-servers.yourname.workers.dev` (type it without `https://`).
3. **Widget mode:** Managed → **Create**.
4. Copy the **Site key** and the **Secret key**.

### 4. Add the three secrets
Worker → **Settings** → **Variables and Secrets** → **Add**, choose type **Secret** each time:

| Name | Value |
|---|---|
| `TURNSTILE_SITE_KEY` | the Site key |
| `TURNSTILE_SECRET` | the Secret key |
| `SESSION_SECRET` | any long random string (30+ random characters, e.g. from a password manager) |

Click **Deploy**/Save. Open your Worker address: you should see the "Quick check", then your servers.

Secrets live in Cloudflare, not in GitHub, and stay in place across every future deploy.

## Adding or changing servers

Edit `src/links.txt` on GitHub and commit. Cloudflare redeploys automatically.

```
# plain URL -> auto-named "Server 1", "Server 2"...
padhloji.netlify.app
# or choose a name
Backup | example.com
```

## Optional hardening (needs your own domain on Cloudflare)

DDoS protection is already automatic. With a custom domain you can also add:
- **Security → Bots → Bot Fight Mode: On**
- **Security → WAF → Rate limiting rules:** path `/api/verify`, about 10 requests per minute per IP, action Block

Custom domain: Worker → Settings → Domains & Routes. Add that hostname to your Turnstile widget too.

## What each layer does

| Layer | Stops |
|---|---|
| Turnstile (checked server-side) | Bots, scrapers, uptime monitors |
| Links only sent after verification | Link harvesting from page source |
| Signed HttpOnly session cookie, 30 min | Re-solving the CAPTCHA on every refresh, forged access |
| Origin / same-origin checks on `/api/*` | Simple scripts and cross-site abuse |
| Cloudflare DDoS + Bot Fight + rate limit | Floods and automated hammering |

No CAPTCHA is 100% bot-proof, and anyone who passes it can still see the links. This stops monitors, crawlers and casual bots.

## Troubleshooting

- **Build fails with a name error:** the Worker name in the dashboard must be exactly `padhloji-servers`, or change `name` in `wrangler.jsonc` to match.
- **"Not configured yet. Missing: …":** add the listed secrets in step 4.
- **CAPTCHA shows an error:** the hostname in the Turnstile widget must match the address you're visiting.
- **Servers show red but the site is up:** status is checked from Cloudflare's network, so a site blocking Cloudflare would look offline.

## Local testing (optional)

`.dev.vars` holds Cloudflare's official always-pass **test** keys and is git-ignored:

```bash
npm install
npx wrangler dev
```

## Files

```
public/index.html   the page
public/logo.png     logo
src/index.js        Worker: Turnstile check, session cookie, live status
src/links.txt       YOUR LINKS (private, only the Worker can read this)
wrangler.jsonc      config
```
