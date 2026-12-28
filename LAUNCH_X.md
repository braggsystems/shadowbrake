# Shadowbrake X launch kit

X only.

## 1. Main launch post

```
We open-sourced Shadowbrake.

Run an AI agent in shadow mode: reads execute, writes are intercepted before they refund, email, or update production.

Retry caps, spend ceilings, kill switch, hash-chained audit log.

pip install shadowbrake
github.com/braggsystems/shadowbrake
```

## 2. Technical follow-up

```
A better model won't stop an agent issuing the same refund 3 times.

Shadowbrake wraps the tool call:
- shadow mode logs the write, doesn't apply it
- retry loops and spend ceilings block deterministically
- burn-in checks the audit hash chain

The harness is the control plane.
```

## 3. Demo / snippet

```
@harness.tool(mode="write", cost_usd=0.20)
def issue_refund(order_id, amount_usd):
    return payments.refund(order_id, amount_usd)

mode="shadow" → function body never runs.
You get a diff preview. The ledger stays untouched.

github.com/braggsystems/shadowbrake
```
