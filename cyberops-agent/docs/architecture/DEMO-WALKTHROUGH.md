# Loopback agent demonstration

The current lab path exercises the same agent workflow as a normal assessment
while restricting the target to a temporary loopback HTTPS server. It does
not contact an external assessment target. A real authenticated OmniRoute
connection is mandatory, including for this demo.

From the repository root:

```bash
export OMNIROUTE_BASE_URL=http://127.0.0.1:20128/v1
export OMNIROUTE_MODEL='your-available-model-id'
export OMNIROUTE_API_KEY='your-local-OmniRoute-key'
python3 run.py --lab
```

CyberOps checks Docker and the existing Compose service, verifies its health,
authenticates to `/v1/models`, and sends a forced function-call canary. The
lab website starts only after those checks succeed. If credentials, model
availability, or function calling are missing, the demo stops before starting
the target server.

The vulnerable site has multiple pages, a login form, a query-bearing link,
a logout route, a session cookie, weak HTTP headers/CORS, a static JavaScript
file with API paths, and public OpenAPI documentation. The agent uses GET
only, skips likely state-changing and query-bearing routes, does not submit
the form or call documented API operations, and does not fetch external
dependencies. It writes JSON, Markdown, and HTML reports plus integrity
evidence under the ignored `cyberops-agent/data/` directory.

This demo can demonstrate LLM-directed skill selection and follow-up tools
only when the configured model actually returns those calls. The automated
loopback integration test uses a test-only observation-driven fake and does
not count as proof of live OmniRoute inference. The live gateway was not
verified until a model and API key are configured in the environment.
