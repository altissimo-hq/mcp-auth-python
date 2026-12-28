# Live-Testing Demo Server (`examples/demo`)

Cloud Run demo server for live OAuth 2.1 testing across Claude, ChatGPT, Antigravity, and Gemini clients:

- Env prefix: `DEMO_MCP_`
- Default Firestore collection: `demo_refresh_families` (TTL field `expireAt`)
- Health probe: `GET /health` -> `{"ok": true}`
- Tool: `whoami` (returns verified identity and whether the client registered via CIMD or DCR)
- Optional `DEMO_MCP_ALLOW_GEMINI=true` (demo-only opt-in accepting `https://oauth-redirect.googleusercontent.com/r/...` because `whoami` holds no business data)

## Build & Push Image

From the root of `mcp-auth-python`:

```bash
gcloud auth configure-docker us-central1-docker.pkg.dev
IMAGE="us-central1-docker.pkg.dev/<project-id>/images/mcp-auth-demo:$(git rev-parse --short HEAD)"
docker build --platform linux/amd64 -f examples/demo/Dockerfile -t "$IMAGE" .
docker push "$IMAGE"
```

Then update `image_tag` in your Cloud Run Terraform configuration and run `terraform apply`.
