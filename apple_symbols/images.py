"""
Symbol lookup among the images of a dyld shared cache, wherever they are read from.

Every image keeps the unslid address it has inside the cache, so an address is resolved by finding
the image whose ``__TEXT`` contains it and then the nearest preceding entry of that image's symbol
table. :class:`ImageSymbols` does that, and leaves reading the images to what holds them: the files
of a tree a cache was split into, or the cache itself.
"""

import bisect
import logging
from abc import ABC, abstractmethod
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from typing import Optional

from apple_symbols._demangle import demangle
from apple_symbols.macho import MachO, Reader, parse_function_starts, parse_macho, read_symbol_name, read_symbols
from apple_symbols.objc import (
    CLASS_DATA,
    CLASS_DATA_MASK,
    CLASS_RO_NAME,
    POINTER_SIZE,
    ByteSource,
    ImageData,
    ObjCMethod,
    PointerDecoder,
    find_pointer_decoder,
    read_objc_methods,
)

logger = logging.getLogger(__name__)

# The image holding the strings of the Objective-C metadata of the whole cache, and telling where
# its selectors start
LIBOBJC_PATH = "/usr/lib/libobjc.A.dylib"
SELECTOR_OFFSETS_SECTION = "__objc_scoffs"
# A tree also holds the images of the shared cache DriverKit extensions run with, which is mapped
# over the same addresses, so only one of the caches gets to be looked up by address
DRIVERKIT_PREFIX = "/System/DriverKit/"

# Anything above it in that section is a pointer
SELECTOR_OFFSETS_MAX_VERSION = 0xFFFF
# Longest class or selector name read
MAX_OBJC_NAME_LENGTH = 1024

# Shared caches get mapped at a multiple of this, and their first image starts well within it
SHARED_CACHE_BASE_ALIGNMENT = 0x2000000


@dataclass(frozen=True)
class SymbolImage:
    """An image of the symbols. `path` is its on-device path."""

    path: str
    uuid: str
    vmaddr: int
    vmsize: int

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]


@dataclass
class _SymbolTable:
    addresses: list[int] = field(default_factory=list[int])
    # Where the name of each symbol is, in what `_open()` gives
    name_offsets: list[int] = field(default_factory=list[int])
    function_starts: list[int] = field(default_factory=list[int])


@dataclass
class _ObjCTable:
    addresses: list[int] = field(default_factory=list[int])
    methods: list[ObjCMethod] = field(default_factory=list[ObjCMethod])


class ImageSymbols(ABC):
    """Resolves addresses to symbols using images, which a subclass reads."""

    def __init__(self, images: list[SymbolImage]) -> None:
        self.images = sorted(images, key=lambda image: image.vmaddr)
        self._addressed = [image for image in self.images if not image.path.startswith(DRIVERKIT_PREFIX)]
        self._starts = [image.vmaddr for image in self._addressed]
        self._by_uuid = {image.uuid: image for image in self.images}
        self._symtabs: dict[str, _SymbolTable] = {}
        self._names: dict[tuple[str, int], str] = {}
        self._machos: dict[str, Optional[MachO]] = {}
        self._objc: dict[str, _ObjCTable] = {}
        self._objc_names: dict[int, Optional[str]] = {}
        self._decode: Optional[PointerDecoder] = None
        self._selector_base: Optional[int] = None
        self._selector_base_read = False

    @abstractmethod
    def _open(self, image: SymbolImage) -> AbstractContextManager[Reader]:
        """Open what holds `image`, which is where the offsets of its Mach-O point into."""

    @abstractmethod
    def _image_bytes(self, image: SymbolImage) -> ByteSource:
        """Get what the file offsets of the segments of `image` index."""

    @abstractmethod
    def _read(self, address: int, size: int) -> Optional[bytes]:
        """Read what the image mapped at the given unslid address holds there, up to the end of its segment."""

    @property
    def has_shared_cache_images(self) -> bool:
        """Whether the tree holds images split out of the shared cache, which is where they get an address."""
        return any(image.vmaddr for image in self.images)

    @property
    def shared_cache_base(self) -> Optional[int]:
        """
        The unslid address the shared cache of these images starts at, or `None` without such images.

        The tree does not keep the header of the cache, so this is derived from its lowest image.
        """
        lowest = next((image.vmaddr for image in self._addressed if image.vmaddr), None)
        return None if lowest is None else lowest - lowest % SHARED_CACHE_BASE_ALIGNMENT

    def image_by_uuid(self, image_uuid: str) -> Optional[SymbolImage]:
        return self._by_uuid.get(image_uuid.lower())

    def image_by_address(self, address: int) -> Optional[SymbolImage]:
        """Get the image whose `__TEXT` contains the given unslid address."""
        index = bisect.bisect_right(self._starts, address) - 1
        if index < 0:
            return None
        image = self._addressed[index]
        return image if address < image.vmaddr + image.vmsize else None

    def _local_symbols(self, image: SymbolImage) -> list[tuple[int, int]]:
        """Get the address and name offset of the symbols of `image` its own symbol table leaves out."""
        return []

    def _symtab(self, image: SymbolImage) -> _SymbolTable:
        symtab = self._symtabs.get(image.path)
        if symtab is not None:
            return symtab
        symtab = _SymbolTable()
        macho = self._macho(image)
        try:
            symbols = self._local_symbols(image)
            with self._open(image) as fd:
                if macho is not None and macho.nsyms:
                    symbols += [
                        (address, macho.stroff + strx)
                        for address, strx in read_symbols(fd, macho, image.vmaddr, image.vmaddr + image.vmsize)
                    ]
                if macho is not None and macho.function_starts_size:
                    fd.seek(macho.function_starts_offset)
                    symtab.function_starts = parse_function_starts(fd.read(macho.function_starts_size), image.vmaddr)
            symbols.sort()
            symtab.addresses = [address for address, _ in symbols]
            symtab.name_offsets = [offset for _, offset in symbols]
        except OSError as e:
            logger.debug(f"Could not read the symbols of {image.path}: {e}")
        self._symtabs[image.path] = symtab
        return symtab

    def _symbol_name(self, image: SymbolImage, offset: int) -> str:
        key = (image.path, offset)
        name = self._names.get(key)
        if name is None:
            with self._open(image) as fd:
                name = read_symbol_name(fd, offset)
            self._names[key] = name
        return name

    def symbolicate(self, image: SymbolImage, address: int) -> Optional[tuple[str, int]]:
        """
        Get the symbol preceding the given unslid address of `image`.

        :returns: The symbol name and the offset of `address` from it, or `None` when the symbol
            table does not name the function the address is in.
        """
        symtab = self._symtab(image)
        index = bisect.bisect_right(symtab.addresses, address) - 1
        function = bisect.bisect_right(symtab.function_starts, address) - 1
        function_start = symtab.function_starts[function] if function >= 0 else None
        if index < 0 or (function_start is not None and function_start > symtab.addresses[index]):
            # The address belongs to a function the symbol table does not name
            return self._symbolicate_objc_method(image, address, function_start)
        symbol_address = symtab.addresses[index]
        try:
            name = self._symbol_name(image, symtab.name_offsets[index])
        except OSError:
            return None
        if not name:
            return None
        return demangle(name), address - symbol_address

    def _symbolicate_objc_method(
        self, image: SymbolImage, address: int, function_start: Optional[int]
    ) -> Optional[tuple[str, int]]:
        """Name the function `address` is in as the Objective-C method it implements, if it is one."""
        if function_start is None:
            # Nothing tells whether the method preceding the address reaches it
            return None
        table = self._objc_table(image)
        index = bisect.bisect_left(table.addresses, function_start)
        if index == len(table.addresses) or table.addresses[index] != function_start:
            return None
        name = self._objc_method_name(table.methods[index])
        return None if name is None else (name, address - function_start)

    def _macho(self, image: SymbolImage) -> Optional[MachO]:
        if image.path not in self._machos:
            try:
                with self._open(image) as fd:
                    self._machos[image.path] = parse_macho(fd)
            except OSError as e:
                logger.debug(f"Could not read {image.path}: {e}")
                self._machos[image.path] = None
        return self._machos[image.path]

    def _read_pointer(self, address: int) -> int:
        data = self._read(address, POINTER_SIZE)
        if data is None or len(data) < POINTER_SIZE or self._decode is None:
            return 0
        return self._decode(int.from_bytes(data, "little"))

    def _read_objc_name(self, address: int) -> Optional[str]:
        if address not in self._objc_names:
            data = self._read(address, MAX_OBJC_NAME_LENGTH) if address else None
            name = data.split(b"\x00", 1)[0].decode(errors="replace") if data else None
            self._objc_names[address] = name or None
        return self._objc_names[address]

    def _objc_selector_base(self) -> Optional[int]:
        """Get the address the method lists of the cache count their selectors from, which libobjc tells."""
        if not self._selector_base_read:
            self._selector_base_read = True
            libobjc = next((image for image in self.images if image.path == LIBOBJC_PATH), None)
            macho = self._macho(libobjc) if libobjc is not None else None
            address, size = macho.objc_sections.get(SELECTOR_OFFSETS_SECTION, (0, 0)) if macho is not None else (0, 0)
            data = self._read(address, size) if size else None
            if data is not None and self._decode is not None:
                # The section holds the bounds of the selectors next to a version, whose place varies
                for offset in range(0, len(data) - len(data) % POINTER_SIZE, POINTER_SIZE):
                    raw = int.from_bytes(data[offset : offset + POINTER_SIZE], "little")
                    if raw > SELECTOR_OFFSETS_MAX_VERSION:
                        self._selector_base = self._decode(raw)
                        break
        return self._selector_base

    def _objc_table(self, image: SymbolImage) -> _ObjCTable:
        table = self._objc.get(image.path)
        if table is not None:
            return table
        table = _ObjCTable()
        self._objc[image.path] = table
        cache_base = self.shared_cache_base
        macho = self._macho(image)
        if cache_base is None or macho is None or not image.vmaddr or not macho.objc_sections:
            return table
        try:
            image_data = ImageData(macho, self._image_bytes(image))
        except OSError as e:
            logger.debug(f"Could not read the Objective-C metadata of {image.path}: {e}")
            return table
        if self._decode is None:
            # Every image of a cache encodes its pointers alike
            self._decode = find_pointer_decoder(image_data, cache_base)
        if self._decode is None:
            return table
        table.methods = read_objc_methods(image_data, self._decode, self._objc_selector_base())
        table.addresses = [method.imp for method in table.methods]
        return table

    def _objc_method_name(self, method: ObjCMethod) -> Optional[str]:
        class_ro = self._read_pointer(method.class_address + CLASS_DATA) & CLASS_DATA_MASK
        class_name = self._read_objc_name(self._read_pointer(class_ro + CLASS_RO_NAME)) if class_ro else None
        selector = self._read_objc_name(method.selector)
        if class_name is None or selector is None:
            return None
        if method.category_name:
            category = self._read_objc_name(method.category_name)
            if category is None:
                return None
            class_name = f"{class_name}({category})"
        return f"{'+' if method.is_class_method else '-'}[{class_name} {selector}]"
