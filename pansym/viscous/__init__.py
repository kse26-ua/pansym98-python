"""pansym.viscous — viscous chain (ARCHITECTURE.md section 2.8).

Inactive on the validation battery: the chain is gated by config[13]
and every curated case runs inviscid; the modules are translated and
kept bit-faithful, not battery-exercised.

Known gap (ARCHITECTURE.md section 9 open question, resolved at
deep-refactor step 28): FUN_0041155e (station v-table producer,
recovered in the pansym_solver helper notes) has NO port_sync module —
the native routine was never translated into the flat port, so there is
nothing to move.  The gap is documented here; no module is fabricated.
"""
