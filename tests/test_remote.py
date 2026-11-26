from typing import Any, Optional

import pytest
from symbolicator_server.client import SymbolicatorClient
from symbolicator_server.models import FoundFunctions, FunctionSymbol, ImageInfo, Kernelcache, SharedCache

from apple_symbols.remote import KERNEL_HIGH_BIT, RemoteDeviceSymbols, RemoteKernelSymbols, RemoteQuery

CACHE_UUID = "8BAF1A04-DCD0-3DDE-97D4-78470487BCCC"
DRIVERKIT_CACHE_UUID = "AA10039A-2C36-38B1-86FB-6FDB4D4B6790"
KERNELCACHE_UUID = "31370FC9-3D00-8949-257B-717E28D14DA6"
RESEARCH_KERNELCACHE_UUID = "42481FDA-4E11-9A5A-368C-828F39E25EB7"
SHARED_CACHE_BASE = 0x180000000
LIBFOO_UUID = "11111111-2222-3333-4444-555555555555"
LIBFOO = ImageInfo(
    LIBFOO_UUID.upper(), "/usr/lib/libfoo.dylib", SHARED_CACHE_BASE + 0x10000, SHARED_CACHE_BASE + 0x11000
)
DK_LIBFOO = ImageInfo(
    "D0D0D0D0-1111-2222-3333-444444444444", "/System/DriverKit/usr/lib/libfoo.dylib", LIBFOO.text_start, LIBFOO.text_end
)
KEXT_UUID = "ABABABAB-CDCD-EFEF-0101-232323232323"
KEXT = ImageInfo(KEXT_UUID, "com.apple.kec.Libm", 0x7FFFFE0007100000, 0x7FFFFE0007101000)
RESEARCH_KERNEL = ImageInfo(
    "EFEFEFEF-0101-2323-4545-676767676767", "com.apple.kernel", 0x7FFFFE0007000000, 0x7FFFFE0007001000
)


class FakeServer:
    def __init__(self) -> None:
        self.symbol_requests: list[tuple[str, Optional[str], Optional[str]]] = []
        self.function_requests = 0

    def find_dscs(self, device: str, build: str) -> list[SharedCache]:
        if (device, build) != ("iPhone17,3", "23E246"):
            return []
        return [SharedCache(DRIVERKIT_CACHE_UUID, SHARED_CACHE_BASE), SharedCache(CACHE_UUID, SHARED_CACHE_BASE)]

    def dsc_images(self, uuid: str) -> Optional[list[ImageInfo]]:
        return {CACHE_UUID: [LIBFOO], DRIVERKIT_CACHE_UUID: [DK_LIBFOO]}.get(uuid.upper())

    def find_kernelcaches(self, device: str, build: str) -> list[Kernelcache]:
        if (device, build) != ("iPhone17,3", "23E246"):
            return []
        return [
            Kernelcache(RESEARCH_KERNELCACHE_UUID, "kernelcache.research.iPhone17,3", None),
            Kernelcache(KERNELCACHE_UUID, "kernelcache.release.iPhone17,3", None),
        ]

    def kernelcache_images(self, uuid: str) -> Optional[list[ImageInfo]]:
        return {KERNELCACHE_UUID: [KEXT], RESEARCH_KERNELCACHE_UUID: [RESEARCH_KERNEL]}.get(uuid.upper())

    def image_symbols(
        self, uuid: str, dsc: Optional[str] = None, kernelcache: Optional[str] = None
    ) -> Optional[list[FunctionSymbol]]:
        self.symbol_requests.append((uuid.upper(), dsc, kernelcache))
        return self._functions(uuid, dsc, kernelcache)

    def _functions(
        self, uuid: str, dsc: Optional[str] = None, kernelcache: Optional[str] = None
    ) -> Optional[list[FunctionSymbol]]:
        if uuid.upper() == LIBFOO_UUID.upper() and (dsc or "").upper() == CACHE_UUID:
            start = LIBFOO.text_start
            return [
                FunctionSymbol(start + 0x200, start + 0x300, "__bar"),
                FunctionSymbol(start + 0x100, start + 0x200, "__foo"),
                FunctionSymbol(start + 0x300, start + 0x400, None),
            ]
        if uuid.upper() == KEXT_UUID and (kernelcache or "").upper() == KERNELCACHE_UUID:
            return [FunctionSymbol(KEXT.text_start + 0x10, KEXT.text_start + 0x20, "_kext_func")]
        return None

    def find_functions(
        self,
        device: Optional[str] = None,
        build: Optional[str] = None,
        images: Optional[dict[str, list[int]]] = None,
        shared_cache_offsets: Optional[list[int]] = None,
        shared_cache_addresses: Optional[list[int]] = None,
        kernelcache: Optional[str] = None,
        kernel_images: Optional[dict[str, list[int]]] = None,
        kernel_addresses: Optional[list[int]] = None,
    ) -> FoundFunctions:
        """What the server answers, of the one image of its shared cache and the one of its kernelcache."""
        self.function_requests += 1

        def function(image: ImageInfo, cache: dict[str, str], address: int) -> Optional[list]:
            return next(
                (list(f) for f in self._functions(image.uuid, **cache) or [] if f.start <= address < f.end), None
            )

        def located(image: ImageInfo, cache: dict[str, str], address: int) -> Optional[list]:
            if not image.text_start <= address < image.text_end:
                return None
            return [image.uuid, function(image, cache, address)]

        dsc = None
        if self.find_dscs(device or "", build or ""):
            cache = {"dsc": CACHE_UUID}
            asked = {uuid: offsets for uuid, offsets in (images or {}).items() if uuid.upper() == LIBFOO.uuid}
            dsc = {
                "start": SHARED_CACHE_BASE,
                "functions": {
                    uuid: [function(LIBFOO, cache, LIBFOO.text_start + offset) for offset in offsets]
                    for uuid, offsets in asked.items()
                },
                "offsets": [located(LIBFOO, cache, SHARED_CACHE_BASE + o) for o in shared_cache_offsets or []],
                "addresses": [located(LIBFOO, cache, address) for address in shared_cache_addresses or []],
                "images": {LIBFOO.uuid: [LIBFOO.path, LIBFOO.text_start, LIBFOO.text_end, CACHE_UUID]},
            }
        found_kernelcache = None
        asked = {uuid: offsets for uuid, offsets in (kernel_images or {}).items() if uuid.upper() == KEXT_UUID}
        if (kernelcache or "").upper() == KERNELCACHE_UUID or (
            self.find_kernelcaches(device or "", build or "") and asked
        ):
            cache = {"kernelcache": KERNELCACHE_UUID}
            found_kernelcache = {
                "uuid": KERNELCACHE_UUID,
                "functions": {
                    uuid: [function(KEXT, cache, KEXT.text_start + offset) for offset in offsets]
                    for uuid, offsets in asked.items()
                },
                "addresses": [located(KEXT, cache, address) for address in kernel_addresses or []],
                "images": {KEXT_UUID: [KEXT.path, KEXT.text_start, KEXT.text_end]},
            }
        return FoundFunctions.from_dict({"dsc": dsc, "kernelcache": found_kernelcache})


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> tuple[SymbolicatorClient, FakeServer]:
    client = SymbolicatorClient("http://symbolicator.invalid")
    fake = FakeServer()
    for name in (
        "find_dscs",
        "dsc_images",
        "find_kernelcaches",
        "kernelcache_images",
        "image_symbols",
        "find_functions",
    ):
        monkeypatch.setattr(client, name, getattr(fake, name))
    return client, fake


def test_device_symbols(server: tuple[SymbolicatorClient, FakeServer]) -> None:
    client, fake = server
    symbols = RemoteDeviceSymbols.for_build(client, "iPhone17,3", "23E246")
    assert symbols.shared_cache_base == SHARED_CACHE_BASE
    assert symbols.has_shared_cache_images

    image = symbols.image_by_uuid(LIBFOO_UUID)
    assert image is not None
    assert image.path == "/usr/lib/libfoo.dylib"
    # The DriverKit cache is mapped over the same addresses, but is not looked up by address
    assert symbols.image_by_address(image.vmaddr + 0x150) == image
    assert symbols.image_by_address(image.vmaddr + image.vmsize) is None

    assert symbols.symbolicate(image, image.vmaddr + 0x104) == ("_foo", 4)
    assert symbols.symbolicate(image, image.vmaddr + 0x200) == ("_bar", 0)
    assert symbols.symbolicate(image, image.vmaddr + 0x310) is None  # unnamed function
    assert symbols.symbolicate(image, image.vmaddr + 0x50) is None  # before any function
    # The functions of an image are fetched once, from its own cache
    assert fake.symbol_requests == [(LIBFOO_UUID.upper(), CACHE_UUID, None)]


def test_device_symbols_unknown_build(server: tuple[SymbolicatorClient, FakeServer]) -> None:
    client, _ = server
    with pytest.raises(LookupError):
        RemoteDeviceSymbols.for_build(client, "iPhone17,3", "00A000")
    with pytest.raises(LookupError):
        RemoteDeviceSymbols.for_shared_cache(client, "00000000-0000-0000-0000-000000000000")


def test_kernel_symbols(server: tuple[SymbolicatorClient, FakeServer]) -> None:
    client, _ = server
    kernel = RemoteKernelSymbols.for_kernelcache(client, KERNELCACHE_UUID.lower())
    assert kernel.has_symbols
    image = kernel.image_by_uuid(KEXT_UUID.lower())
    assert image is not None
    assert image.name == "com.apple.kec.Libm"
    assert image.text_exec == KEXT.text_start | KERNEL_HIGH_BIT
    assert kernel.symbolicate(image.text_exec + 0x14) == ("_kext_func", 4)
    assert kernel.symbolicate(image.text_exec + 0x30) is None
    assert kernel.symbolicate(image.text_exec + 0x2000) is None  # past the kext
    with pytest.raises(LookupError):
        RemoteKernelSymbols.for_kernelcache(client, "00000000-0000-0000-0000-000000000000")


def test_kernel_symbols_of_a_build(server: tuple[SymbolicatorClient, FakeServer]) -> None:
    client, _fake = server
    # the kernelcache of the build which holds the images of the report, not the first one
    kernel = RemoteKernelSymbols.for_build(client, "iPhone17,3", "23E246", [KEXT_UUID.lower(), "unknown"])
    assert kernel.kernelcache_uuid == KERNELCACHE_UUID.lower()
    image = kernel.image_by_uuid(KEXT_UUID)
    assert image is not None
    assert kernel.symbolicate(image.text_exec + 0x14) == ("_kext_func", 4)

    with pytest.raises(LookupError):  # a build the server holds, but none of the images
        RemoteKernelSymbols.for_build(client, "iPhone17,3", "23E246", ["unknown"])
    with pytest.raises(LookupError):  # a build the server does not hold
        RemoteKernelSymbols.for_build(client, "iPhone17,3", "23E247", [KEXT_UUID])


def test_query_names_userland_frames_with_one_request(server: tuple[SymbolicatorClient, FakeServer]) -> None:
    client, fake = server
    query = RemoteQuery(client, "iPhone17,3", "23E246")
    noting = query.userland
    libfoo = SHARED_CACHE_BASE + 0x10000

    def ask(symbols: Any) -> list:
        """Ask as a report does: by image, by an address in the shared cache, and by an offset in it."""
        answers = []
        image = symbols.image_by_uuid(LIBFOO_UUID)
        answers.append(image and symbols.symbolicate(image, image.vmaddr + 0x104))
        image = symbols.image_by_address(libfoo + 0x200)
        answers.append(image and symbols.symbolicate(image, libfoo + 0x200))
        image = symbols.image_by_address(symbols.shared_cache_base + 0x10310)
        answers.append(image and symbols.symbolicate(image, symbols.shared_cache_base + 0x10310))
        answers.append(symbols.image_by_address(libfoo + 0x5000) and "an image")  # past libfoo
        unknown = symbols.image_by_uuid("00000000-0000-0000-0000-000000000000")
        answers.append(unknown and symbols.symbolicate(unknown, unknown.vmaddr + 4))
        return answers

    # every image is there for the frames to be asked, and nothing is named
    assert ask(noting) == [None, None, None, "an image", None]
    assert fake.function_requests == 0

    symbols, kernel = query.fetch()
    assert kernel is None
    assert symbols is not None
    assert symbols.shared_cache_base == SHARED_CACHE_BASE
    assert ask(symbols) == [("_foo", 4), ("_bar", 0), None, None, None]
    image = symbols.image_by_uuid(LIBFOO_UUID)
    assert image == symbols.image_by_address(libfoo + 0x200)
    assert image is not None and image.path == "/usr/lib/libfoo.dylib"
    # all of it came in the one request, with no list of images and no functions of an image
    assert fake.function_requests == 1
    assert fake.symbol_requests == []


def test_query_names_kernel_frames_with_one_request(server: tuple[SymbolicatorClient, FakeServer]) -> None:
    client, fake = server
    query = RemoteQuery(client, "iPhone17,3", "23E246")

    def ask(kernel: Any) -> list:
        """Ask as a report does: by image, and by an address in the kernelcache."""
        answers = []
        for image_uuid in (KEXT_UUID, "00000000-0000-0000-0000-000000000000"):
            image = kernel.image_by_uuid(image_uuid)
            # the call instruction of an address at the start of an image is before it
            answers += [image and kernel.symbolicate(image.text_exec + offset) for offset in (0x14, 0x30, -1)]
        answers.append(kernel.symbolicate((KEXT.text_start + 0x1F) | KERNEL_HIGH_BIT))
        return answers

    assert ask(query.kernel) == [None] * 7
    symbols, kernel = query.fetch()
    assert symbols is not None  # the build has a shared cache, of which nothing was asked
    assert kernel is not None
    # the kernelcache of the build which holds the images which were asked
    assert kernel.kernelcache_uuid == KERNELCACHE_UUID.lower()
    assert ask(kernel) == [("_kext_func", 4), None, None, None, None, None, ("_kext_func", 0xF)]
    image = kernel.image_by_uuid(KEXT_UUID)
    assert image is not None and image.name == "com.apple.kec.Libm"
    assert fake.function_requests == 1
    assert fake.symbol_requests == []


def test_query_of_what_the_server_does_not_hold(server: tuple[SymbolicatorClient, FakeServer]) -> None:
    client, _fake = server
    query = RemoteQuery(client, "iPhone17,3", "00A000")
    image = query.kernel.image_by_uuid(KEXT_UUID)
    assert image is not None
    query.kernel.symbolicate(image.text_exec + 0x14)
    assert query.fetch() == (None, None)

    # a report which tells its kernelcache needs no device
    query = RemoteQuery(client, kernelcache_uuid=KERNELCACHE_UUID.lower())
    image = query.kernel.image_by_uuid(KEXT_UUID)
    assert image is not None
    query.kernel.symbolicate(image.text_exec + 0x14)
    symbols, kernel = query.fetch()
    assert symbols is None
    assert kernel is not None and kernel.symbolicate(KEXT.text_start + 0x14 | KERNEL_HIGH_BIT) == ("_kext_func", 4)
