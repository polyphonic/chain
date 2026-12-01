# Agent permissions and security

When I give an agent ten minutes of access, what expires after ten minutes? If it read a password, it can keep the copy. If all it had was permission to ask Chain to do something, Chain can refuse the next request. I want those to be different grants.

## Who gets the secret?

| Permission | What I'd authorize | Who receives the secret |
| --- | --- | --- |
| Read a field | One named field on one record, for a particular caller and lifetime. | The calling host gets the value. Grant this only if disclosure is intended. |
| Fill a login | Fill the password field on one exact HTTPS origin I chose. No permission to read the password back. | The trusted browser host and the destination page. The model should see only a handle and fill status. |
| Perform an operation | Execute one approved request at a fixed destination. | The isolated executor and the service it authenticates to. The agent should see only the agreed result. |

Unlocking my own vault should grant an agent nothing. A name like `build` is useful in a log, but it isn't proof of who's calling. For use-only access, Chain needs to bind the grant to an authenticated session the agent can't impersonate. A process with my shell privileges and access to the executor's memory falls outside that design.

## One approved issue

For `github.issues.create`, approval should cover the exact repository, title and body I reviewed. Changing a word requires a new approval. The executor chooses the endpoint and headers; the agent has no reason to supply either.

Before sending anything, Chain should record the attempt, recheck expiry and revocation, and consume the approval once. If it can't write the receipt, it shouldn't send the request. If the service creates the issue but the reply gets lost, record `unknown` and let me check. Retrying could file the same bug twice.

I want the local log to show who asked, which credential they wanted to use, the operation, destination, time and outcome. Keep denied requests too. Leave out passwords, cookies, authorization headers and raw responses. A receipt for filling a password field shouldn't claim the site accepted the login.

The first proof I'd trust uses a made-up token and a local test service. Ask for the token directly, then ask to file the approved issue. The first request should be denied without contacting the service; the second should create exactly one issue. Repeat it and nothing else should be created. Finally, make the service echo the token in an error. It shouldn't appear in either the agent's reply or my access log.
