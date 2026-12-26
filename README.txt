LINKDROP — CENTRAL API ONLY (no HTML/frontend)

DEPLOYMENT
1. Upload api.py, requirements.txt and README.txt directly to the GitHub repository root.
2. In Render choose New > Web Service and connect that repository.
3. Runtime: Python 3
   Build Command: pip install -r requirements.txt
   Start Command: gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120 api:app
   Instance Type: Free
   Health Check Path: /health

RENDER ENVIRONMENT VARIABLES
DOWNLOAD_API_TOKEN: optional administrator token (at least 32 characters).
DOWNLOAD_API_TOKENS: optional JSON mapping of individual friends' names to separate random tokens, for example:
{"friend1":"REPLACE_WITH_LONG_RANDOM_TOKEN_1","friend2":"REPLACE_WITH_LONG_RANDOM_TOKEN_2"}
Generate each token privately using: python3 -c "import secrets; print(secrets.token_urlsafe(36))"
Do not commit or publish actual tokens.

ALLOWED_MEDIA_HOSTS: comma-separated exact HTTPS source hostnames explicitly approved for authorized media downloads.
FRONTEND_ORIGIN: comma-separated exact website origins for optional private browser testing, for example:
https://friend-one.example,https://friend-two.example
Do not include paths or trailing slashes. Server-to-server requests do not need a browser Origin header.

API CONTRACT
GET / or /health
Returns JSON service status.

POST /api/download
Authorization: Bearer YOUR_PRIVATE_TOKEN
Content-Type: application/json
Body: {"url":"https://approved-source.example/authorized-media"}
Successful response (200): binary media file with Content-Disposition attachment filename.
Errors: JSON with error message and HTTP status.

For example, from the developer's own machine, use:
curl --fail-with-body -X POST "https://YOUR-APP.onrender.com/api/download" \
  -H "Authorization: Bearer YOUR_PRIVATE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://approved-source.example/authorized-media"}' \
  -o output-file

Use a real authorized media URL and a real API endpoint instead of the examples.

INTEGRATION FOR FRIENDS
Each friend's website keeps its own designs and frontend. For a public-facing project, keep its individual API token in its own server-side code (PHP, Node.js, etc.), never in public JavaScript. The website backend can request the central API and return the file to the browser. For a private HTML-only test, a friend can manually enter their own token at runtime and call the endpoint from an approved origin with fetch. Anyone who can read a public HTML/JavaScript source can read a hardcoded token. CORS is not an authentication mechanism.

LIMITS
Private project testing only. Each file: 25 MiB; one active download at a time; 10 requests/hour shared among all clients within a process; 90-second download timeout. These in-memory limits reset on restart. The API selects one pre-merged format and does not require FFmpeg. Not every site or format works.
Free Render compute can sleep and may be suspended for excessive traffic or bandwidth. It is not unlimited media hosting.
Use only trusted explicitly approved public media sources and content you own or have permission to download. Initial URL validation does not fully protect against redirects or DNS changes. Do not expose this as an unauthenticated public downloader; production needs additional network egress isolation and persistent abuse controls. No DRM or access control bypass.
