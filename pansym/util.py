"""util — hardware-era utility misc (deep-refactor step 17 merge,
docs/refactor/ARCHITECTURE.md sections 2.12 and 3).

sleep_ms (FUN_004479e0, 0x4479e0; KERNEL32.Sleep IAT wrapper),
port_out (FUN_00447a00, 0x447a00; OUT DX,EAX model) and port_in
(FUN_00447a20, 0x447a20; IN EAX,DX model).  This module merges the collision-free subset
of the beep/time/sleep/port-io family (AST-verified: no shared top-level
names at all — no per-module cell mirrors, no mutable state collisions,
no import cycles in the collapsed top-level import graph).  Each original
module docstring is kept verbatim as a bare string literal at the head of
its section; no statement was edited, reordered within a section, or
removed except the duplicated ``from __future__ import annotations``
lines (only one may head a module).

The colliding siblings moved as individual package modules per the
collision rule (PROGRESS.md open questions): beep_tone (FUN_00401804)
and local_time_seconds (FUN_00401862) each carry their own _Ptr32 class
(collision-rule: classes never unify); pc_beep (FUN_00447a40) and
get_local_time_fields (FUN_00447b40) carry _KERNEL32_RESULT dicts with
different contents.  The session-3 reachability probe (full battery,
passive call tracer) found the whole family REACHABLE on the battery
path — beep_tone/pc_beep/port_out/port_in/local_time_seconds/
get_local_time_fields all execute on every run — so these are live
modules, not dead code.  Every flat source module is now a module-alias
transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_004479e0.py (moved verbatim; original docstring below)
# =====================================================================

"""sleep_ms (FUN_004479e0) — KERNEL32.Sleep(*param) IAT wrapper.

Native: 0x4479e0 .. 0x4479f3, 19 addresses, 2 blocks (Ghidra 12.2).
Native body: PUSH EBP; MOV EBP,ESP; MOV EAX,[EBP+8]; MOV ECX,[EAX];
PUSH ECX; CALL dword ptr [0x47a00c] (IAT -> KERNEL32.Sleep); POP EBP;
RET 4 (stdcall: callee cleans the single arg).
Callers: 0x401804 (polished: imports this module's FUN_004479e0 as sleep_ms).
float10 n/a.

Translation notes (facts preserved from the literal translation):
- The sole parameter is a pointer to a dword holding the millisecond count;
  modelled as a 1-element list (param_1[0]).
- Sleep is an external KERNEL32 call through IAT slot 0x47a00c; the call
  is kept behind a module hook so an integration environment can supply
  the real API (same _KERNEL32_RESULT convention as the other IAT stubs).
"""


_KERNEL32_RESULT = {"Sleep": None}


def _KERNEL32_Sleep(milliseconds: int) -> None:
    """IAT 0x47a00c: KERNEL32.Sleep(milliseconds) -> None (stub).

    Native semantics live in kernel32.dll; the stub returns the configured
    result so the call structure stays exercisable.
    """
    return _KERNEL32_RESULT["Sleep"]


def sleep_ms(param_1: list) -> None:
    """Mirror of 0x4479e0..0x4479f2 (stdcall thunk, RET 4)."""
    # 0x4479e8-0x4479ef: MOV EAX,[EBP+8]; MOV ECX,[EAX]; PUSH ECX;
    #                    CALL dword ptr [0x47a00c]
    _KERNEL32_Sleep(param_1[0])
    # 0x4479f0-0x4479f2: POP EBP; RET 4 (callee cleans the arg)
    return


# Backward-compatible native alias (used by FUN_00401804's import).
FUN_004479e0 = sleep_ms


# =====================================================================
# Section: FUN_00447a00.py (moved verbatim; original docstring below)
# =====================================================================

"""port_out (FUN_00447a00) — raw port-output wrapper (OUT DX,EAX).

Native: 0x447a00 .. 0x447a11, 17 addresses, 1 block (Ghidra 12.2).
Native body: OUT DX,EAX (param_1 = port DX, param_2 = value EAX); the
int6 return is the INSTRUCTION'S side effect only -- translated as the
out() plus the documented return rendering.
Callers: 0x45c250 (forrtl_exit_handler_drain), 0x447a40 (pc_beep).
float10 n/a.
"""


_OUT_LOG = []


def _out(port: int, value: int) -> None:
    """Model of the privileged OUT instruction: records the port write."""
    _OUT_LOG.append((port, value))


def port_out(param_1: int, param_2: int) -> int:
    """Mirror of 0x447a00..0x447a10 (OUT DX,EAX; Ghidra uint6 return)."""
    # 0x447a00: out(param_1, param_2)
    _out(param_1, param_2)
    return (param_1 & 0xFFFF) << 0x20   # Ghidra's uint6 return rendering


# Backward-compatible native alias.
FUN_00447a00 = port_out


# =====================================================================
# Section: FUN_00447a20.py (moved verbatim; original docstring below)
# =====================================================================

"""port_in (FUN_00447a20) — raw port-input wrapper (IN EAX,DX).

Native: 0x447a20 .. 0x447a34, 20 addresses, 1 block (Ghidra 12.2).
Native body: IN EAX,DX (param_1 = port DX); return low word.
Callers: 0x45c250 (forrtl_exit_handler_drain), 0x447a40 (pc_beep).
float10 n/a.
"""


_IN_VALUES = {}


def _in(port: int) -> int:
    """Model of the privileged IN instruction: injectable per-port values."""
    return _IN_VALUES.get(port, 0)


def port_in(param_1: int) -> int:
    """Mirror of 0x447a20..0x447a33 (IN EAX,DX; low word returned)."""
    # 0x447a20: uVar1 = in(param_1)
    uVar1 = _in(param_1)
    return uVar1 & 0xFFFF


# Backward-compatible native alias.
FUN_00447a20 = port_in
