# OCI A1 Capacity Sniper

Continuously retries launching an Oracle Cloud Infrastructure (OCI) `VM.Standard.A1.Flex` instance at a configurable interval (default **65 seconds**; automatically backs off on `429` rate limits) using the official OCI REST API signer, with no credentials or OCIDs committed to git.

## How it works

- Sends your exact OCI launch JSON payload to `POST /20160918/instances` signed with `oci.signer.Signer`.
- Performs a **pre-flight check** on startup (and after any network timeout/ambiguous error) to verify auth and stop immediately if an active instance with the same `displayName` or `VM.Standard.A1.Flex` shape already exists.
- Uses idempotent `opc-retry-token` headers on ambiguous retries so a dropped connection never spawns duplicate instances.
- Classifies responses cleanly:
  - `Out of host capacity` -> retries every `INTERVAL_SECONDS` (default `65s`).
  - `429 TooManyRequests` -> honors `Retry-After` or applies exponential backoff (`120s` up to `600s`).
  - Fatal errors (`401`, `403`, `404`, `LimitExceeded`, `InvalidParameter`) -> stops immediately instead of looping.
  - Success (`200`/`201`) -> optionally waits for `RUNNING`, sends optional Discord/Telegram alert, outputs `created=true`, and the GitHub Actions workflow **automatically disables itself**.
- Redacts OCIDs in stdout logs by default (`MASK_IDS=true`) and never prints keys, SSH keys, or webhook tokens.

> **GitHub Actions minutes note:** On a **private** repo, GitHub Free gives 2,000 minutes/month (~33 hours). Running 24/7 hits that limit in ~1.5 days. On a **public** repo, standard runners are unlimited — keep **all** OCIDs, your SSH key, and your private key in **GitHub Secrets** (never in committed files). Alternatively, you can run `python sniper.py` with `MAX_DURATION_SECONDS=0` on one of your existing Always Free `VM.Standard.E2.1.Micro` instances to use zero GitHub minutes.

## GitHub Actions Setup

1. Create a repository and push this code.
2. Go to **Settings -> Secrets and variables -> Actions -> New repository secret** and add:

   | Secret Name | Value |
   | --- | --- |
   | `OCI_USER_OCID` | `user=...` OCID from your OCI config |
   | `OCI_FINGERPRINT` | `fingerprint=...` from your OCI config |
   | `OCI_TENANCY_OCID` | `tenancy=...` OCID from your OCI config |
   | `OCI_REGION` | `region=...` (e.g. `ap-hyderabad-1`) |
   | `OCI_PRIVATE_KEY` | Full contents of your OCI API private `.pem` file |
   | `OCI_LAUNCH_PAYLOAD_JSON` | Your full launch JSON payload (same shape as `payload.example.json`) |

   **Optional secrets:**
   - `OCI_KEY_PASSPHRASE` (only if your `.pem` key is encrypted)
   - `DISCORD_WEBHOOK_URL`
   - `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`

3. Ensure **Settings -> Actions -> General -> Workflow permissions** allows **Read and write permissions** (optional — only needed so the workflow can auto-disable itself once the instance is acquired).
4. Test first via **Actions -> OCI A1 Capacity Sniper -> Run workflow** with `dry_run` checked.
5. Once the dry run passes, run the workflow with `dry_run` unchecked. The `schedule` cron (`17 */6 * * *`, offset off `:00` to avoid congestion) starts a fresh 330-minute (5.5-hour) loop every 6 hours until the instance is launched.

### Optional Repository Variables

Set these under **Settings -> Secrets and variables -> Actions -> Variables** if you want to tune defaults without editing the workflow:

- `INTERVAL_SECONDS` (default: `65`)
- `JITTER_SECONDS` (default: `0`)
- `MAX_DURATION_SECONDS` (default: `19800` = 5.5 hours)
- `MAX_ATTEMPTS` (default: `0` = unlimited within window)
- `STOP_ON_EXISTING_SHAPE` (default: `true` for `VM.Standard.A1.Flex`)
- `WAIT_FOR_RUNNING` (default: `true`)
- `MASK_IDS` (default: `true`)

## Local / Existing VM Usage

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp payload.example.json payload.json  # fill with your real config (gitignored)
```

Export the variables from `.env.example` (or place your `~/.oci/config` file), set `DRY_RUN=true` to test, then set `DRY_RUN=false` and `MAX_DURATION_SECONDS=0` to run continuously.

## Storage Check (Always Free)

Always Free includes **200 GB** total block/boot volume storage across your tenancy. With two `VM.Standard.E2.1.Micro` instances using 50 GB each (100 GB total), a `bootVolumeSizeInGBs` of `100` fits cleanly inside the remaining 100 GB allowance.
