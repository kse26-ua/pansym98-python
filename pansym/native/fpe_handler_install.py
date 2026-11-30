"""fpe_handler_install (FUN_0045ce80) — FPU exception-mask setup + SIGFPE
handler registration (Pansym98.exe).

Native address range: 0x45ce80 .. 0x45cea8 (exclusive end), 40 addresses,
2 basic blocks (Ghidra 12.2, body range 0x45ce80-0x45cea8).
Native signature:  undefined FUN_0045ce80()  [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ECX; ... MOV ESP,EBP; POP EBP;
                  RET
Callers:          - (registered as a callback pointer by FUN_0046e803)
Callees:          FUN_0046e803 (0x46e803)

What it does (literal):
  Sets the x87 control word to (old_cw & 0xffc0) | 0xf2 — i.e. exception
  masks OM|UM|ZM|PM|DM (0xf0) + DM bit (0x02), PC/RC fields taken from the
  old control word's bits 6..15 unchanged (AND 0xffc0 clears only the
  exception-flag bits 0..5, OR 0xf2 sets mask bits) — then calls
  FUN_0046e803(8, fpe_signal_handler).  First argument 8 is the native
  SIGFPE signal number; fpe_signal_handler is the FPE handler (this is the
  classic signal-registration shape, noted as context only — the call is
  translated literally).

Translation notes:
- The x87 control-word mutation is modelled with a module-level _CONTROL
  WORD cell (list of one int) so the FNSTCW/FLDCW pair has observable
  state; on real hardware it changes FPU exception-mask state, which no
  Python float models.


Moved from the flat ``port_sync/FUN_0045ce80.py`` to
``pansym/native/fpe_handler_install.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045ce80.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.crt_signal import FUN_0046e803 as FUN_0046e803  # native 0x46e803 (pending)


def _fpe_signal_handler():
    # Lazy import: fpe_signal_handler imports the shared _CONTROL_WORD cell
    # FROM this module, so a module-level import here would be circular.
    from pansym.native.fpe_signal_handler import fpe_signal_handler
    return fpe_signal_handler


# x87 control word cell (native FNSTCW/FLDCW state); initial value
# UNRESOLVED: the control word at entry is whatever the CRT left it at.
_CONTROL_WORD = [0x027F]  # x87 power-on default 0x037F masked to 16 bits


def fpe_handler_install() -> None:
    """Mirror of 0x45ce80..0x45cea7.  Returns None (void native function)."""
    # 0x45ce85-0x45ce8e: FNSTCW [EBP-2]; AND word [EBP-2],0xffc0;
    #                   OR word [EBP-2],0xf2; FLDCW [EBP-2]
    _CONTROL_WORD[0] = (_CONTROL_WORD[0] & 0xFFC0) | 0x00F2
    # 0x45ce8f-0x45ce97: PUSH 0x45ceb0; PUSH 8; CALL 0x46e803; ADD ESP,8
    FUN_0046e803(8, _fpe_signal_handler())
    return None


# Backward-compatible native alias.
FUN_0045ce80 = fpe_handler_install
