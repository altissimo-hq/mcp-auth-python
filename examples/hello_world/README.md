# Hello World Remote MCP Demo

Minimal remote Streamable HTTP MCP server backed by `altissimo-mcp-auth` for live testing across Claude, ChatGPT, Antigravity, and CLI clients.

## 1. Local Loopback Testing

Generate a signing key (>=32 bytes):

```bash
export MCP_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
```

Create a Google Cloud OAuth 2.0 Web Client with authorized redirect URI:

- `http://127.0.0.1:8080/oauth/google/callback`

Run locally (loopback defaults to `InMemoryRefreshTokenStore`):

```bash
export MCP_BASE_URL="http://127.0.0.1:8080"
export MCP_GOOGLE_CLIENT_ID="<your-google-client-id>"
export MCP_GOOGLE_CLIENT_SECRET="<your-google-client-secret>"
export MCP_ALLOWED_EMAILS="you@example.com"

uv run uvicorn examples.hello_world.app:create_app --factory --host 127.0.0.1 --port 8080
```

Startup logs print the exact callback URL (`Configured upstream OAuth callback URL: ...`).

## 2. Deploy to Google Cloud Run (Live Testing with Claude, ChatGPT & Antigravity)

Start from a local clone of this repository and a Google Cloud project with a Firestore Native database created:

```bash
git clone https://github.com/altissimo-hq/mcp-auth-python.git
cd mcp-auth-python
```

1. **Enable TTL on `expireAt`** in your Firestore Native database:

   ```bash
   gcloud firestore fields ttls update expireAt \
     --collection-group=mcp_auth_refresh_families \
     --enable-ttl \
     --project="${PROJECT_ID}"
   ```

2. **Grant the Cloud Run runtime service account** both `roles/datastore.user` (so `FirestoreRefreshTokenStore` can store rotating refresh-token families via ADC) and `roles/secretmanager.secretAccessor` (so Cloud Run can mount Secret Manager values).

3. **Compute the deterministic Cloud Run URL, copy the Dockerfile into the repo root, and deploy**:

   `gcloud run deploy --source .` only reads a `Dockerfile` in the source directory, so copy `examples/hello_world/Dockerfile` to the repository root first:

   ```bash
   cp examples/hello_world/Dockerfile .

   PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
   export MCP_BASE_URL="https://hello-world-mcp-${PROJECT_NUMBER}.us-central1.run.app"

   gcloud run deploy hello-world-mcp \
     --source . \
     --region us-central1 \
     --allow-unauthenticated \
     --set-env-vars "MCP_BASE_URL=${MCP_BASE_URL}" \
     --set-env-vars "MCP_SERVER_NAME=Hello World MCP" \
     --set-env-vars "MCP_ALLOWED_EMAILS=you@example.com" \
     --set-env-vars "MCP_REFRESH_STORE=firestore" \
     --set-env-vars "MCP_FIRESTORE_PROJECT=${PROJECT_ID}" \
     --set-secrets "MCP_SIGNING_KEY=mcp-signing-key:latest" \
     --set-secrets "MCP_GOOGLE_CLIENT_ID=mcp-google-client-id:latest" \
     --set-secrets "MCP_GOOGLE_CLIENT_SECRET=mcp-google-client-secret:latest"
   ```

   Remove the temporary root `./Dockerfile` afterward (`rm Dockerfile`) to keep your working tree clean, and add `${MCP_BASE_URL}/oauth/google/callback` to your Google Cloud OAuth 2.0 Web Client's Authorized Redirect URIs (or replace `MCP_BASE_URL` with your custom domain origin if fronting Cloud Run with a load balancer).

4. **Connect your MCP clients** to `<MCP_BASE_URL>/mcp` and invoke the `hello_world` tool.
