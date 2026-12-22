"""
Symbol lookup against a symbolicator server (``pip install apple-symbols[remote]``).

The server holds the symbols of scanned IPSWs. Image lists are fetched up front; the functions of an
image the first time an address in it is looked up. That is every image of a shared cache and every
function of an image, megabytes to name a few frames, so a report is named with a ``RemoteQuery``:
it first only notes what the report asks, then asks the server for all of it in one request.
"""

import bisect
from collections.abc import Iterable
from typing import Optional

from symbolicator_server.client import SymbolicatorClient
from symbolicator_server.models import FoundCacheFunctions, FunctionSymbol

from apple_symbols._demangle import demangle
from apple_symbols.images import DRIVERKIT_PREFIX, SymbolImage
from apple_symbols.kernel import KernelImage

# The server stores kernel addresses with bit 63 cleared
KERNEL_HIGH_BIT = 1 << 63


class _FunctionTable:
    def __init__(self) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []
        self.names: list[Optional[str]] = []

    @classmethod
    def build(
        cls, symbols: Optional[list[FunctionSymbol]], high_bits: int = 0, strip_underscore: bool = False
    ) -> "_FunctionTable":
        """
        :param strip_underscore: Drop the leading underscore C symbols carry in a symbol table, as
            :func:`apple_symbols.macho.read_symbol_name` does.
        """
        table = cls()
        for symbol in sorted(symbols or [], key=lambda symbol: symbol.start):
            table.starts.append(symbol.start | high_bits)
            table.ends.append(symbol.end | high_bits)
            name = symbol.name
            if strip_underscore and name is not None and name.startswith("_"):
                name = name[1:]
            table.names.append(name)
        return table

    def lookup(self, address: int) -> Optional[tuple[str, int]]:
        index = bisect.bisect_right(self.starts, address) - 1
        if index < 0 or address >= self.ends[index]:
            return None
        name = self.names[index]
        if name is None:
            return None
        return demangle(name), address - self.starts[index]


def _answer(
    address: int, function: Optional[FunctionSymbol], strip_underscore: bool = False
) -> Optional[tuple[str, int]]:
    """What ``symbolicate()`` answers for the address, from the function the server found for it."""
    if function is None or function.name is None:
        return None
    name = function.name
    if strip_underscore and name.startswith("_"):
        name = name[1:]
    return demangle(name), address - function.start


class RemoteDeviceSymbols:
    """Resolves addresses to symbols using the shared caches a symbolicator server holds."""

    def __init__(
        self,
        client: SymbolicatorClient,
        images: dict[str, list[SymbolImage]],
        shared_cache_base: Optional[int] = None,
        answers: Optional[dict[tuple[str, int], Optional[tuple[str, int]]]] = None,
    ) -> None:
        """
        :param images: The images of each shared cache, by the cache's UUID.
        :param answers: What ``symbolicate()`` answers without asking the server, by the UUID of the
            shared cache and the address.
        """
        self.client = client
        self._cache_of: dict[SymbolImage, str] = {
            image: cache_uuid for cache_uuid, cache_images in images.items() for image in cache_images
        }
        self.images = sorted(self._cache_of, key=lambda image: image.vmaddr)
        self._addressed = [image for image in self.images if not image.path.startswith(DRIVERKIT_PREFIX)]
        self._starts = [image.vmaddr for image in self._addressed]
        self._by_uuid = {image.uuid: image for image in self.images}
        self._shared_cache_base = shared_cache_base
        self._tables: dict[SymbolImage, _FunctionTable] = {}
        self._answers = answers or {}

    @classmethod
    def for_build(cls, client: SymbolicatorClient, device: str, build: str) -> "RemoteDeviceSymbols":
        """
        The shared caches of a device's build, e.g. ``("iPhone17,3", "23E246")``.

        :raises LookupError: If the server has no IPSW of this build for this device.
        """
        caches = client.find_dscs(device, build)
        if not caches:
            raise LookupError(f"{client.server} has no shared cache of {device} {build}")
        images = {cache.uuid: cls._cache_images(client, cache.uuid) for cache in caches}
        # The DriverKit cache is mapped over the same addresses; the base is the other cache's
        base = next(
            (
                cache.shared_region_start
                for cache in caches
                if any(not image.path.startswith(DRIVERKIT_PREFIX) for image in images[cache.uuid])
            ),
            None,
        )
        return cls(client, images, base)

    @classmethod
    def for_shared_cache(
        cls, client: SymbolicatorClient, cache_uuid: str, shared_region_start: Optional[int] = None
    ) -> "RemoteDeviceSymbols":
        """
        One shared cache, by its UUID.

        :raises LookupError: If the server does not have it.
        """
        return cls(client, {cache_uuid: cls._cache_images(client, cache_uuid)}, shared_region_start)

    @staticmethod
    def _cache_images(client: SymbolicatorClient, cache_uuid: str) -> list[SymbolImage]:
        images = client.dsc_images(cache_uuid)
        if images is None:
            raise LookupError(f"{client.server} has no shared cache {cache_uuid}")
        return [
            SymbolImage(image.path, image.uuid.lower(), image.text_start, image.text_end - image.text_start)
            for image in images
        ]

    @property
    def has_shared_cache_images(self) -> bool:
        return any(image.vmaddr for image in self.images)

    @property
    def shared_cache_base(self) -> Optional[int]:
        """The unslid address the shared cache of these images starts at, as the server has it."""
        return self._shared_cache_base

    def image_by_uuid(self, image_uuid: str) -> Optional[SymbolImage]:
        return self._by_uuid.get(image_uuid.lower())

    def image_by_address(self, address: int) -> Optional[SymbolImage]:
        """Get the image whose `__TEXT` contains the given unslid address."""
        index = bisect.bisect_right(self._starts, address) - 1
        if index < 0:
            return None
        image = self._addressed[index]
        return image if address < image.vmaddr + image.vmsize else None

    def symbolicate(self, image: SymbolImage, address: int) -> Optional[tuple[str, int]]:
        """
        Get the function of `image` containing the given unslid address.

        :returns: The function name and the offset of `address` from it, or `None` when no named
            function contains it.
        """
        answered = (self._cache_of[image], address)
        if answered in self._answers:
            return self._answers[answered]
        table = self._tables.get(image)
        if table is None:
            # Userland names come from symbol tables, which the local backend reads without the underscore.
            # Kernel names come mostly from ipsw signatures, which both backends keep as they are.
            symbols = self.client.image_symbols(image.uuid, dsc=self._cache_of[image])
            table = _FunctionTable.build(symbols, strip_underscore=True)
            self._tables[image] = table
        return table.lookup(address)


class RemoteKernelSymbols:
    """Resolves unslid kernel addresses to symbols using a kernelcache a symbolicator server holds."""

    def __init__(
        self,
        client: SymbolicatorClient,
        kernelcache_uuid: str,
        images: list[KernelImage],
        text_ends: dict[str, int],
        answers: Optional[dict[int, Optional[tuple[str, int]]]] = None,
    ) -> None:
        """
        :param text_ends: The unslid end of the `__TEXT_EXEC` of each image, by the image's UUID.
        :param answers: What ``symbolicate()`` answers without asking the server, by the address.
        """
        self.client = client
        self.kernelcache_uuid = kernelcache_uuid
        self.images = sorted(images, key=lambda image: image.text_exec)
        self._starts = [image.text_exec for image in self.images]
        self._text_ends = text_ends
        self._by_uuid = {image.uuid: image for image in self.images}
        self._tables: dict[KernelImage, _FunctionTable] = {}
        self._answers = answers or {}

    @classmethod
    def for_kernelcache(cls, client: SymbolicatorClient, kernelcache_uuid: str) -> "RemoteKernelSymbols":
        """
        A kernelcache, by its UUID.

        :raises LookupError: If the server does not have it.
        """
        images = client.kernelcache_images(kernelcache_uuid)
        if images is None:
            raise LookupError(f"{client.server} has no kernelcache {kernelcache_uuid}")
        return cls(
            client,
            kernelcache_uuid,
            [KernelImage(image.path, image.uuid.lower(), image.text_start | KERNEL_HIGH_BIT) for image in images],
            {image.uuid.lower(): image.text_end | KERNEL_HIGH_BIT for image in images},
        )

    @classmethod
    def for_build(
        cls, client: SymbolicatorClient, device: str, build: str, image_uuids: Iterable[str]
    ) -> "RemoteKernelSymbols":
        """
        The kernelcache of a device's build, for a report which does not tell its kernelcache.

        An IPSW holds several kernelcaches, so the one which holds most of the kernel images the
        report tells is taken.

        :param device: The product type, e.g. ``iPhone17,3``.
        :param build: The build version, e.g. ``23E246``.
        :param image_uuids: The UUIDs of the kernel images the report tells.
        :raises LookupError: If the server has no kernelcache of the build which holds any of them.
        """
        wanted = {image_uuid.lower() for image_uuid in image_uuids}
        best: Optional[RemoteKernelSymbols] = None
        best_held = 0
        for kernelcache in client.find_kernelcaches(device, build):
            symbols = cls.for_kernelcache(client, kernelcache.uuid.lower())
            held = sum(image.uuid in wanted for image in symbols.images)
            if held > best_held:
                best, best_held = symbols, held
        if best is None:
            raise LookupError(f"{client.server} has no kernelcache of {device} {build} with the given images")
        return best

    @property
    def has_symbols(self) -> bool:
        """Whether the server has any image of this kernelcache; its functions are fetched only when looked up."""
        return bool(self.images)

    def image_by_uuid(self, image_uuid: str) -> Optional[KernelImage]:
        return self._by_uuid.get(image_uuid.lower())

    def symbolicate(self, address: int) -> Optional[tuple[str, int]]:
        """
        Get the function containing the given unslid address.

        :returns: The function name and the offset of `address` from it, or `None` when no named
            function contains it.
        """
        if address in self._answers:
            return self._answers[address]
        index = bisect.bisect_right(self._starts, address) - 1
        if index < 0:
            return None
        image = self.images[index]
        if address >= self._text_ends.get(image.uuid, 0):
            return None
        table = self._tables.get(image)
        if table is None:
            symbols = self.client.image_symbols(image.uuid, kernelcache=self.kernelcache_uuid)
            table = _FunctionTable.build(symbols, KERNEL_HIGH_BIT)
            self._tables[image] = table
        return table.lookup(address)


# Where the noting symbols say things are, so what they are then asked tells what is meant
_NOTED_CACHE_BASE = 1 << 62  # above every unslid userland address
_NOTED_KERNEL_IMAGE_SPAN = 1 << 40  # between the images of the kernel, all below its addresses (bit 63)
_NOTED_CACHE_IMAGE = SymbolImage("", "", 0, 0)


class _NotingDeviceSymbols:
    """Has every image and names nothing: notes where in an image or in the shared cache it is asked."""

    has_shared_cache_images = True
    shared_cache_base = _NOTED_CACHE_BASE

    def __init__(self) -> None:
        self.images: list[SymbolImage] = []
        self.offsets: dict[str, set[int]] = {}
        self.cache_offsets: set[int] = set()
        self.cache_addresses: set[int] = set()

    @property
    def noted(self) -> bool:
        """Whether anything was asked."""
        return bool(self.offsets or self.cache_offsets or self.cache_addresses)

    def image_by_uuid(self, image_uuid: str) -> Optional[SymbolImage]:
        return SymbolImage("", image_uuid.lower(), 0, 0)

    def image_by_address(self, address: int) -> Optional[SymbolImage]:
        self._note_in_cache(address)
        return _NOTED_CACHE_IMAGE

    def symbolicate(self, image: SymbolImage, address: int) -> Optional[tuple[str, int]]:
        if image is _NOTED_CACHE_IMAGE:
            self._note_in_cache(address)
        else:
            self.offsets.setdefault(image.uuid, set()).add(address - image.vmaddr)
        return None

    def _note_in_cache(self, address: int) -> None:
        # a report which only tells offsets in the shared cache adds them to our base
        if address >= _NOTED_CACHE_BASE:
            self.cache_offsets.add(address - _NOTED_CACHE_BASE)
        else:
            self.cache_addresses.add(address)


class _NotingKernelSymbols:
    """Has every image and names nothing: notes where in an image or in the kernelcache it is asked."""

    has_symbols = True

    def __init__(self) -> None:
        self.images: list[KernelImage] = []
        self._uuids: list[str] = []
        self.offsets: dict[str, set[int]] = {}
        self.addresses: set[int] = set()

    @property
    def noted(self) -> bool:
        """Whether anything was asked."""
        return bool(self.offsets or self.addresses)

    def image_by_uuid(self, image_uuid: str) -> Optional[KernelImage]:
        image_uuid = image_uuid.lower()
        if image_uuid not in self.offsets:
            self.offsets[image_uuid] = set()
            self._uuids.append(image_uuid)
        return KernelImage("", image_uuid, (self._uuids.index(image_uuid) + 1) * _NOTED_KERNEL_IMAGE_SPAN)

    def symbolicate(self, address: int) -> Optional[tuple[str, int]]:
        if address & KERNEL_HIGH_BIT:
            self.addresses.add(address & ~KERNEL_HIGH_BIT)
            return None
        # the call instruction of an address at the start of an image is one byte before it
        index, offset = divmod(address + 1, _NOTED_KERNEL_IMAGE_SPAN)
        if 0 < index <= len(self._uuids):
            self.offsets[self._uuids[index - 1]].add(offset - 1)
        return None


class RemoteQuery:
    """
    Names what a report asks with one request to a symbolicator server.

    A report is read twice: first with `userland` and `kernel`, which name nothing and only note what
    they are asked, then with what `fetch()` gets for all of it::

        query = RemoteQuery(client, "iPhone17,3", "23E246")
        name_frames(report, query.userland, query.kernel)  # names nothing yet
        name_frames(report, *query.fetch())

    Reading twice keeps one description of where a frame is looked up: the code which names it.
    """

    def __init__(
        self,
        client: SymbolicatorClient,
        device: Optional[str] = None,
        build: Optional[str] = None,
        kernelcache_uuid: Optional[str] = None,
    ) -> None:
        """
        :param device: The product type, e.g. ``iPhone17,3``. Userland frames need it and `build`.
        :param build: The build version, e.g. ``23E246``.
        :param kernelcache_uuid: The kernelcache, for a report which tells it. Without it, the one of
            the build which holds most of the kernel images which were asked is taken.
        """
        self.client = client
        self.device = device
        self.build = build
        self.kernelcache_uuid = kernelcache_uuid
        self.userland = _NotingDeviceSymbols()
        self.kernel = _NotingKernelSymbols()

    def fetch(self) -> tuple[Optional[RemoteDeviceSymbols], Optional[RemoteKernelSymbols]]:
        """
        Ask the server for everything which was noted.

        :returns: The userland and the kernel symbols, which hold the images of what was noted and
            answer it without asking again. `None` for what the server has no shared cache or no
            kernelcache of.
        """
        images = {image_uuid: sorted(offsets) for image_uuid, offsets in self.userland.offsets.items()}
        cache_offsets = sorted(self.userland.cache_offsets)
        cache_addresses = sorted(self.userland.cache_addresses)
        kernel_images = {image_uuid: sorted(offsets) for image_uuid, offsets in self.kernel.offsets.items()}
        kernel_addresses = sorted(self.kernel.addresses)
        found = self.client.find_functions(
            self.device,
            self.build,
            images,
            cache_offsets,
            cache_addresses,
            self.kernelcache_uuid,
            kernel_images,
            kernel_addresses,
        )
        return (
            None if found.dsc is None else self._device_symbols(found.dsc, images, cache_offsets, cache_addresses),
            None
            if found.kernelcache is None
            else self._kernel_symbols(found.kernelcache, kernel_images, kernel_addresses),
        )

    def _device_symbols(
        self,
        found: FoundCacheFunctions,
        images: dict[str, list[int]],
        cache_offsets: list[int],
        cache_addresses: list[int],
    ) -> RemoteDeviceSymbols:
        by_uuid = {
            image_uuid.lower(): SymbolImage(
                info.path, image_uuid.lower(), info.text_start, info.text_end - info.text_start
            )
            for image_uuid, info in found.images.items()
        }
        cache_of = {image_uuid.lower(): cache_uuid for image_uuid, cache_uuid in found.image_caches.items()}
        by_cache: dict[str, list[SymbolImage]] = {}
        for image_uuid, image in by_uuid.items():
            by_cache.setdefault(cache_of[image_uuid], []).append(image)
        answers: dict[tuple[str, int], Optional[tuple[str, int]]] = {}
        for image_uuid, offsets in images.items():
            if image_uuid not in found.functions:
                continue  # not an image of the server, so it is not asked about it again
            image = by_uuid[image_uuid]
            for offset, function in zip(offsets, found.functions[image_uuid]):
                address = image.vmaddr + offset
                answers[cache_of[image_uuid], address] = _answer(address, function, strip_underscore=True)
        located = list(zip(cache_addresses, found.addresses))
        if found.start is not None:
            located += [(found.start + offset, entry) for offset, entry in zip(cache_offsets, found.offsets)]
        for address, entry in located:
            if entry is not None:
                image_uuid, function = entry
                answers[cache_of[image_uuid.lower()], address] = _answer(address, function, strip_underscore=True)
        return RemoteDeviceSymbols(self.client, by_cache, found.start, answers)

    def _kernel_symbols(
        self, found: FoundCacheFunctions, images: dict[str, list[int]], addresses: list[int]
    ) -> RemoteKernelSymbols:
        assert found.uuid is not None
        infos = {image_uuid.lower(): info for image_uuid, info in found.images.items()}
        answers: dict[int, Optional[tuple[str, int]]] = {}
        # the server stores kernel addresses with bit 63 cleared
        for image_uuid, offsets in images.items():
            for offset, function in zip(offsets, found.functions.get(image_uuid, [])):
                address = infos[image_uuid].text_start + offset
                answers[address | KERNEL_HIGH_BIT] = _answer(address, function)
        for address, entry in zip(addresses, found.addresses):
            answers[address | KERNEL_HIGH_BIT] = None if entry is None else _answer(address, entry[1])
        return RemoteKernelSymbols(
            self.client,
            found.uuid.lower(),
            [
                KernelImage(info.path, image_uuid, info.text_start | KERNEL_HIGH_BIT)
                for image_uuid, info in infos.items()
            ],
            {image_uuid: info.text_end | KERNEL_HIGH_BIT for image_uuid, info in infos.items()},
            answers,
        )
