"""
Symbol lookup against a dyld shared cache as the device holds it, with no image split out of it.

Splitting a cache into the Mach-O files of an Xcode ``DeviceSupport`` tree takes Xcode, so macOS.
Everything symbolication reads is in the cache already: the header lists the images, each image
keeps its Mach-O header and its exported symbols where it is mapped, and the ``.symbols`` file
next to the cache holds the local symbols of them all.
"""

import bisect
import mmap
import struct
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Optional

from apple_symbols.images import ImageSymbols, SymbolImage
from apple_symbols.macho import NLIST_64, MachO, parse_macho, parse_symbols

MAGIC = b"dyld_v1"
CACHE_NAME_PATTERN = "dyld_shared_cache_*"
SYMBOLS_SUFFIX = ".symbols"

# dyld_cache_header: mappingOffset and mappingCount, localSymbolsOffset, imagesTextOffset and imagesTextCount
HEADER_MAPPINGS = (0x10, struct.Struct("<2I"))
HEADER_LOCAL_SYMBOLS = (0x48, struct.Struct("<Q"))
HEADER_IMAGES_TEXT = (0x88, struct.Struct("<2Q"))
# What a header has to reach for it to list the text of its images
HEADER_IMAGES_TEXT_END = 0x98
# dyld_cache_mapping_info: address, size, fileOffset, maxProt, initProt
MAPPING = struct.Struct("<3Q2I")
# dyld_cache_image_text_info: uuid, loadAddress, textSegmentSize, pathOffset
IMAGE_TEXT = struct.Struct("<16sQ2I")
# dyld_cache_local_symbols_info: nlistOffset, nlistCount, stringsOffset, stringsSize, entriesOffset, entriesCount
LOCAL_SYMBOLS_INFO = struct.Struct("<6I")
# dyld_cache_local_symbols_entry_64: dylibOffset, nlistStartIndex, nlistCount
LOCAL_SYMBOLS_ENTRY = struct.Struct("<Q2I")

MAX_PATH_LENGTH = 1024


def _map(file: Path) -> Optional[mmap.mmap]:
    """Map a file of a cache, or `None` for any other file."""
    with open(file, "rb") as fd:
        if fd.read(len(MAGIC)) != MAGIC:
            return None
        return mmap.mmap(fd.fileno(), 0, access=mmap.ACCESS_READ)


def _mappings(data: mmap.mmap) -> list[tuple[int, int, int]]:
    """Get the address, the size and the file offset of what a file of a cache maps."""
    offset, count = HEADER_MAPPINGS[1].unpack_from(data, HEADER_MAPPINGS[0])
    return [
        MAPPING.unpack_from(data, offset + MAPPING.size * index)[:3]
        for index in range(count)
        if offset + MAPPING.size * (index + 1) <= len(data)
    ]


class _CacheData:
    """
    The files of a cache read as one: what they map by its offset from the base of the cache,
    followed by the symbols file.

    It is read by slices like `bytes` and by seeking like a file. Both take the same offsets.
    """

    def __init__(self, cache: Path) -> None:
        main = _map(cache)
        if main is None:
            raise ValueError(f"{cache} is not a dyld shared cache")
        self.main = main
        self._files = [main]
        self._position = 0
        mappings = _mappings(main)
        if not mappings:
            main.close()
            raise ValueError(f"{cache} maps nothing")
        self.base = mappings[0][0]
        # Offset from the base, size, file, offset in the file
        self._regions = [(address - self.base, size, main, offset) for address, size, offset in mappings]
        symbols: Optional[mmap.mmap] = None
        # The sub caches and the symbols file are named after the cache: `.01`, `.25.dylddata`, `.symbols`
        for file in sorted(cache.parent.glob(f"{cache.name}.*")):
            data = _map(file) if file.is_file() else None
            if data is None:
                continue
            self._files.append(data)
            if file.name == cache.name + SYMBOLS_SUFFIX:
                symbols = data
            else:
                self._regions += [
                    (address - self.base, size, data, offset) for address, size, offset in _mappings(data)
                ]
        self._regions.sort(key=lambda region: region[0])
        #: Where the symbols file starts, `None` without one
        self.symbols_offset: Optional[int] = None
        self._size = max(start + size for start, size, _, _ in self._regions)
        if symbols is not None:
            self.symbols_offset = self._size
            self._regions.append((self._size, len(symbols), symbols, 0))
            self._size += len(symbols)
        self._starts = [start for start, _, _, _ in self._regions]

    def close(self) -> None:
        for file in self._files:
            file.close()

    def read_at(self, offset: int, size: int) -> bytes:
        """Read up to `size` bytes at `offset`, cut where nothing is mapped."""
        chunks: list[bytes] = []
        while size > 0 and offset >= 0:
            index = bisect.bisect_right(self._starts, offset) - 1
            if index < 0:
                break
            start, length, data, file_offset = self._regions[index]
            relative = offset - start
            chunk = data[file_offset + relative : file_offset + min(relative + size, length)]
            if not chunk:
                break
            chunks.append(chunk)
            offset += len(chunk)
            size -= len(chunk)
        return b"".join(chunks)

    def __len__(self) -> int:
        return self._size

    def __getitem__(self, key: slice, /) -> bytes:
        start, stop, _ = key.indices(self._size)
        return self.read_at(start, stop - start)

    def seek(self, offset: int, /) -> int:
        self._position = offset
        return offset

    def read(self, size: int, /) -> bytes:
        data = self.read_at(self._position, size)
        self._position += len(data)
        return data

    # Opened like the file of an image, and left open for the next one
    def __enter__(self) -> "_CacheData":
        return self

    def __exit__(self, *_: object) -> None:
        pass


def find_shared_cache(root: Path) -> Optional[Path]:
    """
    Get the main file of the dyld shared cache below `root` (or `root` itself, when it is that file).

    The main file is the one with no extension. The cache DriverKit extensions run with is not it.
    """
    if root.is_file():
        return root
    return next(
        (
            file
            for file in sorted(root.rglob(CACHE_NAME_PATTERN))
            if "." not in file.name and "DriverKit" not in file.parts and file.is_file()
        ),
        None,
    )


class SharedCacheSymbols(ImageSymbols):
    """Resolves addresses to symbols using a dyld shared cache which was not split into its images."""

    def __init__(self, cache: Path) -> None:
        """
        :param cache: The main file of the cache. Its sub caches and its symbols file are next to it.
        :raises ValueError: When it is not a cache this reads.
        """
        try:
            self._data = _CacheData(cache)
        except struct.error as e:
            raise ValueError(f"{cache} is cut short") from e
        try:
            images = self._read_images(cache)
        except (ValueError, struct.error) as e:
            self._data.close()
            raise ValueError(f"{cache} is not a cache this reads: {e}") from e
        super().__init__(images)
        #: The main file of the cache
        self.cache = cache
        # Where the symbol table and the strings of the local symbols are, and which symbols each image has
        self._nlists = 0
        self._strings = 0
        self._locals: dict[int, tuple[int, int]] = {}
        self._read_local_symbols()

    def _read_images(self, cache: Path) -> list[SymbolImage]:
        main = self._data.main
        mapping_offset, _ = HEADER_MAPPINGS[1].unpack_from(main, HEADER_MAPPINGS[0])
        if mapping_offset < HEADER_IMAGES_TEXT_END:
            raise ValueError("its format does not list the text of its images")
        offset, count = HEADER_IMAGES_TEXT[1].unpack_from(main, HEADER_IMAGES_TEXT[0])
        images: list[SymbolImage] = []
        for index in range(count):
            image_uuid, address, size, path = IMAGE_TEXT.unpack_from(main, offset + IMAGE_TEXT.size * index)
            name = main[path : path + MAX_PATH_LENGTH].split(b"\x00", 1)[0].decode(errors="replace")
            images.append(SymbolImage(path=name, uuid=str(uuid.UUID(bytes=image_uuid)), vmaddr=address, vmsize=size))
        return images

    @classmethod
    def load(cls, root: Path) -> "SharedCacheSymbols":
        """
        Read the cache `root` is, or the one below it.

        Nothing is indexed: the header of a cache already lists its images.

        :raises ValueError: When there is no cache, or it is not one this reads.
        """
        cache = find_shared_cache(root)
        if cache is None:
            raise ValueError(f"no dyld shared cache below {root}")
        return cls(cache.resolve())

    def close(self) -> None:
        """Let go of the files of the cache."""
        self._data.close()

    @property
    def shared_cache_base(self) -> Optional[int]:
        return self._data.base

    def _read_local_symbols(self) -> None:
        # shortcut: only the symbols file of a split cache (iOS 15 and later) is read, so the images of an
        # older cache are named by their exported symbols alone. Read its 32-bit entries when one is needed.
        symbols = self._data.symbols_offset
        if symbols is None:
            return
        header = self._data.read_at(symbols + HEADER_LOCAL_SYMBOLS[0], HEADER_LOCAL_SYMBOLS[1].size)
        if len(header) < HEADER_LOCAL_SYMBOLS[1].size:
            return
        info = symbols + HEADER_LOCAL_SYMBOLS[1].unpack(header)[0]
        data = self._data.read_at(info, LOCAL_SYMBOLS_INFO.size)
        if info == symbols or len(data) < LOCAL_SYMBOLS_INFO.size:
            return
        nlists, _, strings, _, entries, entries_count = LOCAL_SYMBOLS_INFO.unpack(data)
        self._nlists = info + nlists
        self._strings = info + strings
        data = self._data.read_at(info + entries, LOCAL_SYMBOLS_ENTRY.size * entries_count)
        data = data[: len(data) - len(data) % LOCAL_SYMBOLS_ENTRY.size]
        self._locals = {offset: (start, count) for offset, start, count in LOCAL_SYMBOLS_ENTRY.iter_unpack(data)}

    def _open(self, image: SymbolImage) -> _CacheData:
        return self._data

    def _image_bytes(self, image: SymbolImage) -> _CacheData:
        return self._data

    def _local_symbols(self, image: SymbolImage) -> list[tuple[int, int]]:
        start, count = self._locals.get(image.vmaddr - self._data.base, (0, 0))
        data = self._data.read_at(self._nlists + NLIST_64.size * start, NLIST_64.size * count)
        return [
            (address, self._strings + strx)
            for address, strx in parse_symbols(data, image.vmaddr, image.vmaddr + image.vmsize)
        ]

    def _macho(self, image: SymbolImage) -> Optional[MachO]:
        if image.path not in self._machos:
            base = self._data.base
            macho = parse_macho(self._data, image.vmaddr - base)
            if macho is not None:
                # The file offsets of an image of a cache are of the file its segment is in. They are made
                # offsets from the base of the cache, which is what the cache is read by.
                linkedit = next((segment for segment in macho.segments if segment.name == "__LINKEDIT"), None)
                if linkedit is None:
                    macho.nsyms = macho.function_starts_size = 0
                else:
                    delta = linkedit.vmaddr - base - linkedit.fileoff
                    macho.symoff += delta
                    macho.stroff += delta
                    macho.function_starts_offset += delta
                macho.segments = [replace(segment, fileoff=segment.vmaddr - base) for segment in macho.segments]
            self._machos[image.path] = macho
        return self._machos[image.path]

    def _read(self, address: int, size: int) -> Optional[bytes]:
        return self._data.read_at(address - self._data.base, size) or None
