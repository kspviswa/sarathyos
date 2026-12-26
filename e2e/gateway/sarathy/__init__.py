"""Fixture package: the *gateway half* of Sarathy Clients, vendored for e2e.

This directory is **not** the gateway. The real one lives in the private
``sarathy`` repo (module ``sarathy/sc``). It is copied here, unmodified, so that
``sarathyos`` can run its own end-to-end proof without a checkout of another
repository. See ``../README.md`` for provenance, the pinned commit and the
refresh procedure.

Nothing in here is imported by the SC daemon. It exists only for
``e2e/run_e2e.sh`` and ``e2e/gateway_harness.py``.
"""
