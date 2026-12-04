# bpsc-ai
Backend for BPSC AI (Buds Public School And College app). Netlify Function at `/api/ai`.
Verifies the caller's Firebase ID token (project bpsc-57e33), then calls Google Gemini with the key from the Netlify environment variable `GEMINI_API_KEY`. The key is never in this repo or the app.
