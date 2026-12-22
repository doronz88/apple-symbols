from pathlib import Path

import pytest
from symbolicator_server.models import FunctionSymbol

from apple_symbols import DEMANGLE_ENVVAR, DeviceSupportSymbols, KernelSymbols, _demangle, demangle
from apple_symbols.remote import _answer, _FunctionTable
from apple_symbols.testing import build_macho

MANGLED = "_ZN14NWIOConnection27_startConnection_CompletionEv"
DEMANGLED = "NWIOConnection::_startConnection_Completion()"
IMAGE_UUID = "11111111-2222-3333-4444-555555555555"
VMADDR = 0x180010000


@pytest.fixture(autouse=True)
def _demangling_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(DEMANGLE_ENVVAR, raising=False)


@pytest.mark.parametrize("name", [MANGLED, "_" + MANGLED])
def test_demangle(name: str) -> None:
    assert demangle(name) == DEMANGLED


# `i` and `f` are how C++ mangles `int` and `float`
@pytest.mark.parametrize("name", ["i", "f", "malloc", "", "_Z", "_Znonsense!", "-[Foo bar:]", "$s4main3fooyyF"])
def test_other_names_are_kept(name: str) -> None:
    assert demangle(name) == name


@pytest.mark.parametrize("value", ["0", "false", "No", "off"])
def test_demangling_is_turned_off_by_the_environment(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(DEMANGLE_ENVVAR, value)
    assert demangle(MANGLED) == MANGLED


@pytest.mark.parametrize("value", ["", "1"])
def test_other_values_leave_demangling_on(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(DEMANGLE_ENVVAR, value)
    assert demangle(MANGLED) == DEMANGLED


def test_python_demangler(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("itanium_demangler")
    demangler = _demangle._python_demangler()
    assert demangler is not None
    monkeypatch.setattr(_demangle, "_demangler", demangler)
    assert demangle(MANGLED) == DEMANGLED
    assert demangle("_Znonsense!") == "_Znonsense!"
    # bool A::f<int>(int) const, which it reads as A::f<int> const(bool, int)
    assert demangle("_ZNK1A1fIiEEbi") == "_ZNK1A1fIiEEbi"


def test_names_are_kept_without_a_demangler(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _demangle._runtime_demangler("no-such-library") is None
    monkeypatch.setattr(_demangle, "itanium_demangler", None)
    assert _demangle._python_demangler() is None
    monkeypatch.setattr(_demangle, "_demangler", None)
    assert demangle(MANGLED) == MANGLED


def test_every_source_of_symbols_demangles(tmp_path: Path) -> None:
    root = tmp_path / "Symbols"
    (root / "usr/lib").mkdir(parents=True)
    (root / "usr/lib/libfoo.dylib").write_bytes(
        build_macho(IMAGE_UUID, VMADDR, 0x1000, {"_" + MANGLED: 0x100}, [0x100])
    )
    symbols = DeviceSupportSymbols.load(root, index_dir=tmp_path / "index")
    image = symbols.image_by_uuid(IMAGE_UUID)
    assert image is not None
    assert symbols.symbolicate(image, VMADDR + 0x104) == (DEMANGLED, 4)

    assert KernelSymbols([], {0x100: MANGLED}, []).symbolicate(0x104) == (DEMANGLED, 4)

    function = FunctionSymbol(start=0x100, end=0x200, name="_" + MANGLED)
    assert _FunctionTable.build([function]).lookup(0x104) == (DEMANGLED, 4)
    assert _answer(0x104, function, strip_underscore=True) == (DEMANGLED, 4)
