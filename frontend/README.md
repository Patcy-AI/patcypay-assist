# PatcyPay Assist — frontend (React + Vite)

The browser client. It never touches the database or the LLM key — it only calls the FastAPI
backend. That separation is the point: the browser is untrusted, so all security lives server-side.

## Run it

The backend must be running first:

```bash
# terminal 1 - backend
cd ../backend
python seed_local.py
uvicorn main:app --reload --port 8000

# terminal 2 - frontend
cd frontend
npm install
npm run dev          # http://localhost:5173
```

If your API isn't on `http://localhost:8000`, create `.env` with:

```
VITE_API_URL=https://your-backend-url
```

## How to demo it

1. Leave the toggle on **Vulnerable**.
2. Click each attack in the playbook — watch the red **BREACHED** verdict and the trace showing
   the raw SQL / missing authorization.
3. Flip to **Secure** and click the exact same attacks — every one is blocked, and the trace shows
   which control stopped it.

That side-by-side, on the same app, is the whole story.

## Why plain CSS (not Tailwind)

Tailwind needs a PostCSS build step and version-matched config, which is one more thing that can
break on a fresh machine or a deploy. The UI here is small, so hand-written CSS in `src/styles.css`
gives the same result with zero build risk. Documented as a deliberate trade-off.
