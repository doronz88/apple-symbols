import ctypes
import os
import re
import sys
from typing import Any, Callable, Optional

try:
    import itanium_demangler as _itanium_demangler  # pyright: ignore[reportMissingImports, reportMissingTypeStubs, reportUnknownVariableType]
except ImportError:  # not installed on macOS, see pyproject.toml
    _itanium_demangler = None
itanium_demangler: Any = _itanium_demangler  # it has no types

#: Names are demangled unless this environment variable says not to (``0``, ``false``, ``no`` or ``off``)
DEMANGLE_ENVVAR = "APPLE_SYMBOLS_DEMANGLE"

# A block's invocation function has two more underscores, and a symbol table one more on all of them.
# Demanglers also take a bare type, making the C function `i` an `int`, so nothing else may reach them.
_MANGLED = re.compile(r"_?((?:__)?_Z.+)", re.DOTALL)

# What itanium-demangler gives away a wrong answer by: a template argument it did not resolve, its own nodes, a
# reference to a reference, a negative number, and a const template method, whose return type it takes for an argument
_MALFORMED = re.compile(r"\{T|\bNode[ (]|&&&|\)n\d|> const\(")

CXX_RUNTIME = "/usr/lib/libc++.1.dylib" if sys.platform == "darwin" else "libstdc++.so.6"

_Demangler = Callable[[str], Optional[str]]


def _runtime_demangler(library: str) -> Optional[_Demangler]:
    """The demangler of the given C++ runtime library, `None` if this host does not have it."""
    try:
        cxa_demangle = ctypes.CDLL(library).__cxa_demangle
        free = ctypes.CDLL(None).free
    except (OSError, AttributeError):
        return None
    cxa_demangle.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    cxa_demangle.restype = ctypes.c_void_p
    free.argtypes = [ctypes.c_void_p]
    free.restype = None

    def demangler(name: str) -> Optional[str]:
        result = cxa_demangle(name.encode(errors="replace"), None, None, None)
        if not result:
            return None
        try:
            return ctypes.string_at(result).decode(errors="replace")
        finally:
            free(result)

    return demangler


def _python_demangler() -> Optional[_Demangler]:
    """
    A demangler in pure Python, which runs anywhere: Windows has no other, its C++ runtime knowing only its own
    mangling. It leaves names of a few of Apple's extensions (blocks, Objective-C protocols) mangled.
    """
    if itanium_demangler is None:
        return None

    def demangler(name: str) -> Optional[str]:
        try:
            demangled = str(itanium_demangler.parse(name) or "")
        except Exception:  # a name it trips over must not fail the caller, which has the mangled one
            return None
        return demangled if demangled and not _MALFORMED.search(demangled) else None

    return demangler


_demangler = _runtime_demangler(CXX_RUNTIME) or _python_demangler()


def demangle(name: str) -> str:
    """
    Get the readable form of a C++ symbol name, e.g. ``Foo::bar(int)`` of ``_ZN3Foo3barEi``.

    Any other name is returned as it is, and so is every name when :data:`DEMANGLE_ENVVAR` turns this off
    or this host has nothing to demangle with.
    """
    mangled = _MANGLED.fullmatch(name)
    if mangled is None or _demangler is None:
        return name
    if os.environ.get(DEMANGLE_ENVVAR, "").strip().lower() in ("0", "false", "no", "off"):
        return name
    return _demangler(mangled[1]) or name
