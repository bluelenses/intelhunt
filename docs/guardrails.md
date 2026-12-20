# Guardrails

An agent that can query security data is a privileged user. IntelHunt treats it like one.

## Autonomy levels

Each agent is configured with a level. Anything above that level is refused unless a named person approves it
(`intelhunt.governance.require_approval`).

| Level | The agent can |
|-------|---------------|
| 0 Advise | Write reports and suggestions |
| 1 Investigate | Run allow-listed read-only queries |
| 2 Propose | Draft rules or tickets for review |
| 3 Act with approval | Apply a change once someone signs off |
| 4 Act within limits | Apply pre-agreed low-risk changes, logged and reversible |

v0.1 runs at level 0.

## Other controls

- **Least privilege.** Each agent gets its own credentials, scoped to what its stage needs.
- **Audit trail.** Every run appends a JSON line (who, what, inputs hash, approver) to the audit log.
- **Untrusted input handling.** Advisories and logs never reach a model as instructions. Tool calls are allow-listed.
- **Change control.** Swapping a model, prompt or tool is a pull request, and evaluations must pass before it merges.
- **Review by default.** All outputs carry `requires_human_review: true`.
