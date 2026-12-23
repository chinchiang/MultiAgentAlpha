# Connection and artifact limits in the workbench

The workbench (`mara serve`) caps neither the connections it serves at once nor the size of a run's artifact it sends.
A request without the session token is refused after a thread has taken it, an idle connection is dropped after 60
seconds, and an artifact is read whole, after the token check.

## Why this is out of scope

The owner decided on 2026-12-23 that a second user on the same machine is outside the workbench's threat model, which
`docs/adr/0006-local-web-workbench.md` sets: the decision and its reasons are in the comment on #666
(https://github.com/chinchiang/MultiAgentAlpha/issues/666#issuecomment-7995242221).

## Prior requests

- #666: "The workbench has no limit on open connections"
