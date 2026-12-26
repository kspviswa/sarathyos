# End-to-end tests

`./run_e2e.sh` builds the real `sc` program and runs it against the mock gateway in
`sc/internal/mockgateway`. The tests are in `sc/e2e`. They need only Go.

## Version 1 leftovers

Everything else here speaks protocol version 1 and does not work with the current
client: `gateway/`, `gateway_harness.py`, `ns/`, `tcp_relay.py`, `dashboard_server.py`
and `capture_*.sh`. They stay until the Sarathy gateway speaks version 2. Then the
vendored copy can be refreshed or all of it removed (`ToDo.md`, T9).
