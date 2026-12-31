# Aquaverse Shopee Commerce

Read-only sales analytics for a Shopee Thailand shop. The public GitHub Pages UI uses illustrative demo data; live or sandbox shop data is served only by the local Python backend. No credentials belong in this public repository.

## Start

1. Install Python 3.10+ and download or clone this repository.
2. Run `start.bat` on Windows or `python server.py` on macOS/Linux.
3. Open http://127.0.0.1:8766/ and use Settings to enter your sandbox Partner ID and a freshly generated Test Partner Key. The key is kept in the local server process, never written to GitHub or returned to the browser.
4. Enable GitHub Pages in Settings > Pages, deploy from `main` / root. Register `https://sascha-gerteis.github.io/` as Test Redirect URL Domain in Shopee Open Platform. Create a Thailand test shop under Console > Test Account (Sandbox v2).
5. Click Authorize shop. Sign into the Shopee test shop, then return to the dashboard. If the automatic callback is blocked, copy the callback URL into Settings and complete authorization. The auth code expires quickly.
6. Sync orders and optionally retrieve escrow details. Only authorized sandbox data appears until live app approval and a production integration are completed.

API: Shopee Open API v2, sandbox only. Backend binds to loopback, uses HMAC-SHA256 signatures, state-checked callback, refresh token rotation, SQLite, 15-day order windows and pagination. Local files and credentials must not be published. Finance coverage is explicitly shown; escrow is not a bank payout report. The dashboard does not request buyer addresses or phone numbers. All order amounts are buyer order totals, not recognized revenue or profit.

For remote access, deploy a separately authenticated HTTPS backend with persistent storage and secrets management. GitHub Pages alone cannot safely execute the API or protect private sales data.
