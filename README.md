# Aquaverse Shopee Commerce V2

Read-only analytics for Shopee Thailand: overview, sales, orders, products, advertising, finance, management insights and connection diagnostics. Public GitHub Pages shows clearly labeled fictional sample data. No private data or credentials belong in this public repository.


## Deploy the private live dashboard

[Deploy to Render](https://render.com/deploy?repo=https://github.com/sascha-gerteis/aquaverse-shopee-dashboard)

Review the free test service in your Render workspace, enter the rotated Live API Partner Key and a private password of at least 20 characters in Render's secret fields, and approve. Render provides an HTTPS service URL. Log in with username `aquaverse` and the password you set. Open Settings, authorize the actual store, and copy the full callback URL from the GitHub callback page into the hosted dashboard's Settings. The callback's local-launch shortcut is for desktop users only. Free Render storage is ephemeral: shop tokens and cached analytics can be lost when the service restarts; production requires persistent storage. GitHub Pages itself is not a live backend. No secrets are committed to the repository.

## Quick start (Windows)

1. Download the repository ZIP and extract it. Install Python 3.10 or newer.
2. Run `start.bat` for the sandbox or `start_live.bat` for production. Close the old server before switching environments. Both use http://127.0.0.1:8766/.
3. Under Settings enter the correct environment's Partner ID and Partner Key. These are retained in the local Python process only. Tokens and records are kept in the local SQLite database under the gitignored .local directory. Rotate any previously exposed key. Sandbox and live databases are separate.
4. Enable GitHub Pages from main / root, and register https://sascha-gerteis.github.io/ as the correct Test or Live Redirect URL Domain in Shopee Open Platform. Callback: https://sascha-gerteis.github.io/aquaverse-shopee-dashboard/callback.html
5. Click Authorize shop, sign into the correct Shopee shop, copy the callback URL, and paste it into Settings > Complete authorization. The code is time limited and the state must match.
6. Use Sync all data for order and product-campaign advertising data. Use Finance > Sync escrow records for completed orders. Permissions, API access and sandbox test records must exist. For production, Shopee must approve the application and issue live credentials, and the real shop must authorize the app. Test credentials cannot fetch live sales.

## Data sources

- Connected shop: API data; no silent substitution of sample data.
- Sample data: clearly marked fictional data; useful for reviewing the interface.
- Imported reports: in Settings, download the normalized UTF-8 CSV templates and map Seller Centre exports. Sales requires one row per order item with repeated identical order total per order; advertising requires one row per campaign per date. Use THB, YYYY-MM-DD dates, and explicit campaign types (e.g., GMV Max Auto Bidding, GMV Max Custom ROAS). Imports remain in local browser memory for that session. This is not an automatic raw Excel export parser.

## Advertising

Uses the documented product-level campaign ID list and daily performance API. Sync windows are chunked, campaign IDs paginated, and daily rows deduplicated. ROAS is summed GMV / summed spend; CTR is clicks / impressions; CPC is spend / clicks; cost per order is spend / broad attributed orders. Broad and direct attribution remain separate. A campaign with at least ฿500 spend and 5 orders qualifies for the highlighted ranking (a configurable design threshold in index.html). API auto/manual and placement fields are displayed as returned; combined placements are not inferred to be Search or Discovery. Exact GMV Max subtype, Shop GMV Max, CPAS, shop-wide totals and other unreturned ad sources require additional reports or permissions. Ads attributed GMV is not added to order sales. No automatic campaign changes or ad spending.

## Limitations

Sales counts are order totals for eligible THB orders, not recognized revenue or contribution margin. Product rankings are based on ordered item values; ticket redemption needs park ticketing data. Escrow coverage is shown and is not equivalent to bank payouts. Live API responses and full browser integration still require validation with an authorized shop. GitHub Pages alone cannot safely execute the API or serve confidential analytics. For remote access, deploy a separately authenticated HTTPS backend with secrets management and persistent storage. The current backend is loopback-only.

## Expanded Shopee coverage (read-only)

The live backend now attempts five data families in a full sync:

- Orders and order details.
- Product CPC campaigns and shop-level CPC daily performance.
- GMV Max / GMS campaign and item performance.
- Affiliate Marketing Solution (AMS): shop performance, channel breakdowns (AllChannel, SocialMedia, ShopeeVideo, LiveStreaming), affiliate leaderboard, product performance, video/livestream content, open/targeted campaigns, conversions, managed affiliates, open-campaign product enrollment and commission validation reports.

### Required Shopee permissions

In Shopee Open Platform > App Management > your live app > API Permission, enable the **Affiliate Marketing Solution Management** permission (AMS module 127). Ads API permission is also required for CPC and GMV Max reporting. Some GMS endpoints may additionally be restricted by seller eligibility. The dashboard records partial source failures instead of replacing missing data with zero.

AMS reporting is not real-time. It uses Shopee's latest reporting date (AmsMarker) and its required Day/Week/Month/Last7d/Last30d period alignment. SocialMedia is Shopee's affiliate-attributed external social channel; it is not paid Meta/Google/TikTok spend. External paid media requires separate platform credentials and APIs. The Marketing page labels those sources as not connected rather than inventing data.

CPC campaign totals, shop-level CPC totals, GMS totals and affiliate-attributed sales are distinct measures. Do not add overlapping Shopee attribution totals together as if they were separate orders or revenue.

## Hosted authentication recovery

Render environment variables hold the existing Partner ID, Partner Key and dashboard password. Do not enter them in the hosted UI or commit them. The authenticated browser receives a signed, Secure, HttpOnly session cookie and an authenticated AES-encrypted shop authorization backup. A server restart can restore the shop token from the same browser; access tokens are refreshed as needed, and updated backups are returned to the browser. The login cookie lasts 90 days and renews near expiry. The backup cannot recover an already-lost authorization, an expired/revoked refresh token, a cleared cookie or a token superseded by another browser's refresh. Server-side order/advertising history still requires a persistent disk or database; the free Render filesystem is temporary. A paid persistent disk can be mounted by configuring DASHBOARD_DATA_DIR to the disk mount path. No live tokens are logged or written to GitHub.
