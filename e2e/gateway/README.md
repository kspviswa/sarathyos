# Vendored gateway fixture (e2e only)

The end-to-end run needs both halves of Sarathy Clients. The gateway half lives
in the private `sarathy` repo (`sarathy/sc/`), so it is copied here to keep this
repository testable on its own.

## Provenance

| | |
|---|---|
| Source repo | private `sarathy` |
| Source branch | `feat/sc-clients` |
| Pinned commit | `c75097ef60f17f3a2eed4dc69569a1ce06e87ff9` |
| Copied | 2026-12-26 |
| Files | `sarathy/sc/{__init__,approvals,cli,dashboard_api,ledger,mcp_bridge,registry,schemas,ws}.py` |

The `sarathy/sc/*.py` files are copies of the source, with **one redaction**:
`approvals.py` carries `DEFAULT_TELEGRAM_CHAT_ID = ""` where the gateway has the
operator's numeric chat id, because this repository is public. Set
`SARATHY_TELEGRAM_CHAT_ID` if you ever need the real transport. Do not edit any
other line here; changes belong in the gateway repo, and this copy gets
refreshed.

Two shims make the copy importable without the rest of the gateway:

- `sarathy/config/loader.py` — `get_data_dir()`, used by `registry.py` only when
  no explicit database path is given (`SC_REGISTRY_DB` normally wins).
- `sarathy/channels/manager.py` — a `ChannelManager` placeholder. `approvals.py`
  imports it inside `wait_for_decision` and discards it; the real channel owns
  the Telegram update stream, which the harness does not run.

`e2e/gateway_harness.py` imports the fixture through `PYTHONPATH`, which
`run_e2e.sh` sets to this directory.

## Refresh

```bash
cd ~/ws/sarathy && git checkout feat/sc-clients
for f in __init__ approvals cli dashboard_api ledger mcp_bridge registry schemas ws; do
  git show feat/sc-clients:sarathy/sc/$f.py > \
    ~/ws/sarathy_clients_workspace/sarathyos/e2e/gateway/sarathy/sc/$f.py
done
git rev-parse feat/sc-clients   # update the pinned commit above
```

Then run `./e2e/run_e2e.sh`. If the protocol changed, `protos/` changed too, and
both ends must move together.
