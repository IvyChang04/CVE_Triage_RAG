# Deploying the API to Cloud Run

The FastAPI backend deploys to Cloud Run (scales to zero when idle). The static UI
(`web/`) goes on GitHub Pages and calls this service. Secrets live in Secret Manager.

Values used below (change as you like):

| | |
|---|---|
| Region | `us-central1` |
| Service | `cve-triage-api` |
| Project | `cve-triage-rag` (your project id) |

---

## 1. One-time account setup (browser + CLI)

**Install the gcloud CLI** (not currently installed):

```bash
brew install --cask google-cloud-sdk
gcloud init          # sign in, pick/create a config
gcloud auth login
```

**Create a project and link billing** (Cloud Run has an always-free tier, but a billing
account must be linked — you won't be charged within free limits):

1. In the [Cloud Console](https://console.cloud.google.com) create a project, e.g. `cve-triage-rag`.
2. **Billing → Link a billing account** to it.
3. Set a budget alert: **Billing → Budgets & alerts → Create budget** (e.g. $5, email at 50/90/100%).

```bash
gcloud config set project cve-triage-rag
```

**Enable the APIs:**

```bash
gcloud services enable run.googleapis.com cloudbuild.googleapis.com \
  artifactregistry.googleapis.com secretmanager.googleapis.com
```

**Atlas network access:** Cloud Run has no fixed egress IP, so in MongoDB Atlas
**Network Access** add `0.0.0.0/0`, and use the **read-only** DB user in `MONGODB_URI`
for the API (ingest/sync keep the read-write user).

---

## 2. Create the secrets

```bash
printf '%s' 'mongodb+srv://READONLY_USER:PASS@cluster.xxxx.mongodb.net/?retryWrites=true&w=majority' \
  | gcloud secrets create MONGODB_URI --data-file=-
printf '%s' 'YOUR_NVD_KEY'      | gcloud secrets create NVD_API_KEY --data-file=-
printf '%s' 'YOUR_VOYAGE_KEY'   | gcloud secrets create VOYAGE_API_KEY --data-file=-
printf '%s' 'YOUR_ANTHROPIC_KEY'| gcloud secrets create ANTHROPIC_API_KEY --data-file=-
```

Grant the Cloud Run runtime service account read access:

```bash
PROJECT_NUMBER=$(gcloud projects describe cve-triage-rag --format='value(projectNumber)')
SA="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
for s in MONGODB_URI NVD_API_KEY VOYAGE_API_KEY ANTHROPIC_API_KEY; do
  gcloud secrets add-iam-policy-binding "$s" \
    --member="serviceAccount:${SA}" --role="roles/secretmanager.secretAccessor"
done
```

---

## 3. Deploy

`--source .` builds from the repo's `Dockerfile` via Cloud Build (no manual push). The
`.dockerignore` keeps `web/`, `data/`, `tests/`, and secrets out of the image.

```bash
gcloud run deploy cve-triage-api \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --min-instances 0 --max-instances 2 \
  --memory 512Mi --cpu 1 --timeout 120 \
  --set-env-vars MONGODB_DB=cve_triage \
  --set-secrets MONGODB_URI=MONGODB_URI:latest,NVD_API_KEY=NVD_API_KEY:latest,VOYAGE_API_KEY=VOYAGE_API_KEY:latest,ANTHROPIC_API_KEY=ANTHROPIC_API_KEY:latest
```

The command prints a service URL like `https://cve-triage-api-xxxx.us-central1.run.app`.

**Smoke test:**

```bash
curl https://cve-triage-api-xxxx.us-central1.run.app/health
curl -X POST https://cve-triage-api-xxxx.us-central1.run.app/triage \
  -H 'Content-Type: application/json' \
  -d '{"query": "Log4j JNDI remote code execution"}'
```

---

## 4. Point the UI at it

Open the deployed page, paste the service URL into the **API endpoint** field (it's
saved to `localStorage`), and uncheck demo mode. Or hardcode a default in `web/app.js`.

CORS is already locked to `https://ivychang04.github.io` in `app/api.py`
(`ALLOWED_ORIGINS`) — update that list if your Pages origin differs, and redeploy.

---

## Notes

- **Cost control:** `--max-instances 2` caps concurrency; the per-IP rate limit
  (10 req/min) in `app/api.py` and the hard LLM spend cap in the Anthropic console bound
  spend. Scale-to-zero means no charge while idle.
- **Cold starts:** the first request after idle takes a few seconds; the UI shows a loading
  state and falls back to sample data on timeout.
- **Latency:** with the unpaid Voyage tier, live queries are slow (throttle). Add a Voyage
  payment method for sub-second responses (still free within the token allowance).
