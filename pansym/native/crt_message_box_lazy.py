"""crt_message_box_lazy — MessageBoxA wrapper with lazy user32 binding
(Pansym98.exe @ 0x475cb6).

Native address range: 0x475cb6 .. 0x475d3f (exclusive end), 137
addresses, 17 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00475cb6(undefined4 param_1, undefined4
                   param_2, undefined4 param_3)   [cdecl]
Frame:            PUSH EBX/ESI/EDI
Globals touched:  0x607908/0c/10 (the user32 function pointer cells;
                  image 0), literals 0x47d588 ("user32.dll"),
                  0x47d57c ("MessageBoxA"), 0x47d56c ("GetActiveWindow"),
                  0x47d558 ("GetLastActivePopup")
Calls:            LoadLibraryA via [0x47a024] (EXTERNAL:0xa),
                  GetProcAddress via [0x47a020] (EXTERNAL:0x9), the
                  three pointers indirectly
Caller:           0x47072c (crt_nmsg_write)

What it does (literal):
  MessageBox wrapper: one-time user32.dll load + GetProcAddress of
  MessageBoxA/GetActiveWindow/GetLastActivePopup (failure -> 0), then
  the owner window resolution (GetActiveWindow + GetLastActivePopup)
  and MessageBoxA(owner, text, caption, style).

Translation notes:
- The pointers are native addresses resolved via _NATIVE_REGISTRY
  (UNRESOLVED until integration binds them; the module-level cells
  default to None).
- The literal first-bind path returns _msgbox(...) immediately after a
  successful MessageBoxA resolution (the GetActiveWindow/
  GetLastActivePopup pair resolves on the same branch, before the
  call); a failed load resolves to the plain 0 return.


Moved from the flat ``port_sync/FUN_00475cb6.py`` to
``pansym/native/crt_message_box_lazy.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00475cb6.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

_S_USER32 = 0x47D588         # "user32.dll"
_S_MSGBOXA = 0x47D57C        # "MessageBoxA"
_S_GETACTIVE = 0x47D56C      # "GetActiveWindow"
_S_GETLASTPOPUP = 0x47D558   # "GetLastActivePopup"

# 0x607908/0c/10 — the lazily-resolved user32 function pointer cells
# (PE image initial value 0, modelled as None == "not yet bound").
msgbox_a_ptr: Optional[int] = None          # 0x607908
get_active_window_ptr: Optional[int] = None  # 0x60790c
get_last_active_popup_ptr: Optional[int] = None  # 0x607910

_NATIVE_REGISTRY: Dict[int, Callable[..., Any]] = {}


def _call_ptr(name: str, addr: Optional[int], *args: Any) -> Any:
    fn = _NATIVE_REGISTRY.get(addr if addr is not None else 0)
    if fn is None:
        raise AssertionError(
            "UNRESOLVED: no Python callable registered for %s (0x%x)"
            % (name, addr if addr else 0))
    return fn(*args)


def LoadLibraryA(name: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!LoadLibraryA ([0x47a024] IAT)."""
    return 0


def GetProcAddress(hModule: int, name: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetProcAddress ([0x47a020] IAT)."""
    return 0


def crt_message_box_lazy(text: int, caption: int, style: int) -> int:
    """Mirror of 0x475cb6..0x475d3e (see docstring).

    text:    native `undefined4 param_1` — MessageBox text pointer.
    caption: native `undefined4 param_2` — caption pointer.
    style:   native `undefined4 param_3` — MB_* style flags.
    Returns: int — the MessageBoxA result (0 when binding failed).
    """
    global msgbox_a_ptr, get_active_window_ptr, get_last_active_popup_ptr
    # 0x475cb6-0x475d17: CMP [0x607908],0 ; JNZ already-bound
    if msgbox_a_ptr is None:
        h_module = LoadLibraryA(_S_USER32)
        if h_module != 0:
            msgbox_a_ptr = GetProcAddress(h_module, _S_MSGBOXA)
            if msgbox_a_ptr is not None:
                get_active_window_ptr = GetProcAddress(h_module, _S_GETACTIVE)
                get_last_active_popup_ptr = GetProcAddress(h_module,
                                                          _S_GETLASTPOPUP)
                return _msgbox(text, caption, style)
        return 0
    return _msgbox(text, caption, style)


def _msgbox(text: int, caption: int, style: int) -> int:
    """The owner-resolution + MessageBoxA tail (0x475d18..0x475d3e)."""
    owner = 0
    if get_active_window_ptr is not None:
        owner = _call_ptr("GetActiveWindow", get_active_window_ptr)
        if owner != 0 and get_last_active_popup_ptr is not None:
            owner = _call_ptr("GetLastActivePopup",
                              get_last_active_popup_ptr, owner)
    return _call_ptr("MessageBoxA", msgbox_a_ptr, owner, text, caption, style)


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00475cb6 = crt_message_box_lazy
