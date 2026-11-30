"""crt_signal_dispatch — CRT signal() installer/dispatcher at 0x46e947 (Pansym98.exe).

Native address range: 0x46e947 .. 0x46ea74 (exclusive end), 301 addresses,
39 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0046e947(int param_1)   [cdecl]
Frame:            PUSH ESI/EDI (+PUSH EBX in the 8/0xb/4 arm);
                  the param_1 stack slot is reused for the saved
                  console mode (the 8-path restore value)
Globals touched:  SIGINT/SIGBREAK/SIGABRT/SIGTERM handler slots
                  (0x607788..94, signal handler slots; image 0),
                  saved signal state 0x60779c (image 0),
                  current console mode 0x48a6c4 (image 0x8c),
                  handler-table base/count 0x48a6b8/0x48a6bc (image 3/7),
                  the handler table at 0x48a648 (12-byte entries)
Calls:            signal_table_find_by_number (0x46ea74, handler-table
                  lookup; polished in this batch), crt_fast_exit
                  (0x46e265; polished helper) for the no-handler fatal
                  path, the installed handler pointers indirectly
                  (CALL ESI, 1 or 2 cdecl args)
Caller:           0x46f81e

Translation notes (facts preserved from the literal translation):
- CRT signal() installer/dispatcher (SIG_COMPAT_HANDLER core): selects
  the handler slot by signal number (2/0xf/0x15/0x16 direct slots,
  4/8/0xb via signal_table_find_by_number), validates the current cell
  (1 = SIG_IGN -> return 0; 0 = SIG_DFL -> crt_fast_exit(3)), clears
  state, calls the previous handler, and for 8 additionally switches
  the console mode to 0x8c, zeroes the 12-byte handler table from
  entry handler_region_start for handler_region_count entries, and
  restores the old mode afterwards.
- Flow per the asm: the 8/0xb/4 arm resets the saved signal state (8
  also saves the old mode into the param_1 slot); the 8-path runs the
  table wipe then the 2-arg handler call and the restore; 0xb/4 fall
  into the slot-cleared 1-arg handler call and the state restore.  The
  else arm (2/0xf/0x15/0x16) never reaches the table wipe (sig != 8
  always) and returns straight from the handler call.
- Handler pointers are native addresses: UNRESOLVED: invoked through
  _call_native (the _NATIVE_REGISTRY hook); the 4/8/0xb slot cell lives
  inside the 0x46ea74 table and is modelled by _DwordCell (integration
  must back it consistently).
- Globals hold their PE-image initial values; runtime CRT code updates
  them.


Moved from the flat ``port_sync/FUN_0046e947.py`` to
``pansym/native/crt_signal_dispatch.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e947.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.crt_exit_forwarder import crt_fast_exit                # native 0x46e265 (polished helper)

U32 = 0xFFFFFFFF

# PE-image initial values.
_SIGINT_HANDLER = 0        # 0x607788, signal 2
_SIGBREAK_HANDLER = 0      # 0x60778c, signal 0x15
_SIGABRT_HANDLER = 0       # 0x607790, signal 0x16
_SIGTERM_HANDLER = 0       # 0x607794, signal 0x0f
_saved_signal_state = 0    # 0x60779c
_handler_region_start = 3  # 0x48a6b8
_handler_region_count = 7  # 0x48a6bc
_console_mode = 0x8C       # 0x48a6c4

_HANDLER_TABLE_BASE = 0x48A648                  # 12-byte handler entries

# Runtime registries (integration hooks for native handler addresses and
# the 0x46ea74 table cells).
_NATIVE_REGISTRY: dict[int, object] = {}
_TABLE_CELLS: dict[int, list[int]] = {}


class _DwordCell:
    """A native dword cell (handler slot / table entry) by address."""

    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr & 0xFFFFFFFF

    def get(self) -> int:
        return _TABLE_CELLS.get(self.addr, [0])[0]

    def set(self, v: int) -> None:
        _TABLE_CELLS.setdefault(self.addr, [0])[0] = v & 0xFFFFFFFF


# Direct-slot cells (module-level globals, keyed like the natives).
_SLOTS = {0x607788: "_SIGINT_HANDLER", 0x60778C: "_SIGBREAK_HANDLER",
          0x607790: "_SIGABRT_HANDLER", 0x607794: "_SIGTERM_HANDLER"}


def _direct_slot(addr: int) -> "_DirectSlot":
    return _DirectSlot(addr)


class _DirectSlot:
    """Write-through access to one of the direct signal handler slots."""

    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr

    def set(self, v: int) -> None:
        globals()[_SLOTS[self.addr]] = v & 0xFFFFFFFF


def _call_native(addr: int, *args) -> object:
    """UNRESOLVED: call a native handler pointer with cdecl args.

    A null/None handler is SIG_DFL: the native default action terminates
    the process (the abort path); modelled as SystemExit.
    """
    if not addr:
        raise SystemExit(3)
    fn = _NATIVE_REGISTRY.get(addr)
    if fn is None:
        raise AssertionError(
            "UNRESOLVED: no Python callable registered for native "
            "address 0x%x" % addr)
    return fn(*args)


def crt_signal_dispatch(signal_number: int) -> int:
    """Mirror of 0x46e947..0x46ea73 (CRT signal() installer/dispatcher).

    signal_number: the signal number.  Returns the previous handler
    (0/1), 0 after a successful dispatch, or 0xffffffff for unknown
    signals.
    """
    global _saved_signal_state, _console_mode
    sig = signal_number & 0xFFFFFFFF
    # 0x46e954-0x46e978: dispatch chain (DEC/SUB idiom)
    if signal_number == 2:                       # SIGINT
        slot_cell = _direct_slot(0x607788)
        handler = _SIGINT_HANDLER
    elif signal_number in (4, 8, 0xB):           # SIGILL / SIGFPE / SIGSEGV
        from pansym.native.signal_table_find_by_number import signal_table_find_by_number  # native 0x46ea74
        entry_ptr = signal_table_find_by_number(signal_number)
        slot_cell = _DwordCell(entry_ptr + 8)
        handler = slot_cell.get()                # native MOV ESI,[EAX+8]
    elif signal_number == 0xF:                   # SIGTERM
        slot_cell = _direct_slot(0x607794)
        handler = _SIGTERM_HANDLER
    elif signal_number == 0x15:                  # SIGBREAK
        slot_cell = _direct_slot(0x60778C)
        handler = _SIGBREAK_HANDLER
    else:
        if signal_number != 0x16:                # SIGABRT
            return 0xFFFFFFFF
        slot_cell = _direct_slot(0x607790)
        handler = _SIGABRT_HANDLER
    saved_state = _saved_signal_state
    saved_mode = _console_mode
    if handler == 1:
        return 0                                 # SIG_IGN
    if handler == 0:
        crt_fast_exit(3)                         # SIG_DFL: fatal
    if signal_number in (8, 0xB, 4):
        _saved_signal_state = 0
        if signal_number == 8:
            _console_mode = 0x8C
            signal_number = saved_mode           # native MOV [EBP+8],EDX
        # LAB_0046ea0b:
        if sig != 8:
            pass                                 # falls into the 1-arg path
        else:
            # table wipe (do-while, count = handler_region_count)
            if _handler_region_start < ((_handler_region_count + _handler_region_start)
                                        & 0xFFFFFFFF):
                remaining = ((_handler_region_count + _handler_region_start)
                             - _handler_region_start) & 0xFFFFFFFF
                cell = _DwordCell(_handler_region_start * 0xC + _HANDLER_TABLE_BASE)
                while True:
                    cell.set(0)
                    cell = _DwordCell(cell.addr + 0xC)
                    remaining = (remaining - 1) & 0xFFFFFFFF
                    if remaining == 0:
                        break
            _call_native(handler, 8, _console_mode)
            # LAB_0046ea5a:
            _console_mode = signal_number        # restore the old mode
            _saved_signal_state = saved_state
            return 0
        # LAB_0046ea37 (the 0xb/4 fall-through and the !8 goto):
        slot_cell.set(0)
        _call_native(handler, sig)
        # sig in (0xb, 4) -> LAB_0046ea5a:
        _saved_signal_state = saved_state
        return 0
    else:
        saved_state = signal_number              # native slot reuse (dead store)
        # LAB_0046ea0b: sig != 8 for these signals -> the 1-arg path
        slot_cell.set(0)
        _call_native(handler, sig)
        # sig not in (0xb, 4) -> return 0 (never reaches ea5a)
        return 0
