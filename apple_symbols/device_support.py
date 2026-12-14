"""
Symbol lookup against an Xcode ``DeviceSupport`` ``Symbols`` tree.

The tree holds the device's dyld shared cache split back into one Mach-O per image, which takes
Xcode. One whose cache was not split is read by :mod:`apple_symbols.shared_cache` instead, and
:func:`load_device_symbols` reads either.
"""

import bisect
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import BinaryIO, Optional

from apple_symbols._cache import default_cache_dir
from apple_symbols.images import DRIVERKIT_PREFIX, ImageSymbols, SymbolImage
from apple_symbols.macho import parse_macho
from apple_symbols.shared_cache import SharedCacheSymbols

logger = logging.getLogger(__name__)

INDEX_VERSION = 2
INDEX_DIRNAME = "device_support_index"

DEVICE_SUPPORT_ROOT = Path("~/Library/Developer/Xcode/iOS DeviceSupport")

# Address and size of a segment, and the index of its image
_Segment = tuple[int, int, int]


def _scan(root: Path) -> tuple[list[SymbolImage], list[_Segment]]:
    images: list[SymbolImage] = []
    segments: list[_Segment] = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            file = Path(dirpath) / filename
            try:
                with open(file, "rb") as fd:
                    macho = parse_macho(fd)
            except OSError:
                continue
            if macho is None or macho.uuid is None or macho.vmaddr is None:
                continue
            if macho.vmaddr:
                # Only the images of the shared cache have addresses of their own to be found by
                segments += [
                    (segment.vmaddr, segment.vmsize, len(images))
                    for segment in macho.segments
                    if segment.filesize and segment.name != "__LINKEDIT"
                ]
            images.append(
                SymbolImage(
                    path="/" + file.relative_to(root).as_posix(),
                    uuid=macho.uuid,
                    vmaddr=macho.vmaddr,
                    vmsize=macho.vmsize,
                )
            )
    return images, segments


def fingerprint(root: Path) -> list[int]:
    """
    Get a value which changes whenever a file is added to or removed from the tree.

    That is what touches the modification time of a directory, so no file has to be looked at.
    """
    count = 0
    latest = 0
    for dirpath, _dirnames, _filenames in os.walk(root):
        count += 1
        latest = max(latest, os.stat(dirpath).st_mtime_ns)
    return [count, latest]


class DeviceSupportSymbols(ImageSymbols):
    """Resolves addresses to symbols using the Mach-O files below `root`."""

    def __init__(self, root: Path, images: list[SymbolImage], segments: Optional[list[_Segment]] = None) -> None:
        """
        :param segments: Address and size of the segments of the images, each with the index of its
            image in `images`. They locate what the Objective-C metadata of an image refers to
            outside of it, so the methods of categories and of stripped images go unnamed without.
        """
        super().__init__(images)
        self.root = root
        self._segments = sorted(
            (
                (vmaddr, vmsize, images[index])
                for vmaddr, vmsize, index in segments or []
                if not images[index].path.startswith(DRIVERKIT_PREFIX)
            ),
            key=lambda segment: segment[0],
        )
        self._segment_starts = [vmaddr for vmaddr, _, _ in self._segments]

    @classmethod
    def load(cls, root: Path, index_dir: Optional[Path] = None) -> "DeviceSupportSymbols":
        """
        Index the images below `root`.

        Reading the headers of a whole tree takes a while, so the index is kept in `index_dir`
        (:func:`default_cache_dir` by default) and reused for as long as no file is added to
        or removed from the tree.
        """
        root = root.resolve()
        if index_dir is None:
            index_dir = default_cache_dir() / INDEX_DIRNAME
        index_file = index_dir / f"{hashlib.sha256(str(root).encode()).hexdigest()[:16]}.json"
        tree_fingerprint = fingerprint(root)
        try:
            index = json.loads(index_file.read_text())
            if (
                index["version"] == INDEX_VERSION
                and index["root"] == str(root)
                and index["fingerprint"] == tree_fingerprint
            ):
                return cls(
                    root,
                    [SymbolImage(*image) for image in index["images"]],
                    [(vmaddr, vmsize, image) for vmaddr, vmsize, image in index["segments"]],
                )
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            pass

        logger.info(f"Indexing symbols of {root}")
        images, segments = _scan(root)
        try:
            index_dir.mkdir(parents=True, exist_ok=True)
            index_file.write_text(
                json.dumps({
                    "version": INDEX_VERSION,
                    "root": str(root),
                    "fingerprint": tree_fingerprint,
                    "images": [[image.path, image.uuid, image.vmaddr, image.vmsize] for image in images],
                    "segments": segments,
                })
            )
        except OSError as e:
            logger.debug(f"Could not store the symbols index at {index_file}: {e}")
        return cls(root, images, segments)

    def _open(self, image: SymbolImage) -> BinaryIO:
        return open(self.root / image.path.lstrip("/"), "rb")

    def _image_bytes(self, image: SymbolImage) -> bytes:
        return (self.root / image.path.lstrip("/")).read_bytes()

    def _read(self, address: int, size: int) -> Optional[bytes]:
        index = bisect.bisect_right(self._segment_starts, address) - 1
        if index < 0:
            return None
        vmaddr, vmsize, image = self._segments[index]
        macho = self._macho(image) if address < vmaddr + vmsize else None
        if macho is None:
            return None
        segment = next((segment for segment in macho.segments if segment.vmaddr == vmaddr), None)
        if segment is None or address - vmaddr >= segment.filesize:
            return None
        try:
            with open(self.root / image.path.lstrip("/"), "rb") as fd:
                fd.seek(segment.fileoff + address - vmaddr)
                return fd.read(min(size, segment.filesize - (address - vmaddr)))
        except OSError:
            return None


def load_device_symbols(root: Path, index_dir: Optional[Path] = None) -> ImageSymbols:
    """
    Get the symbols of the ``Symbols`` tree of a device: of the images its shared cache was split
    into, or of the cache itself when the tree holds it as the device does.

    :param index_dir: Where the index of the images of a tree is kept, see :meth:`DeviceSupportSymbols.load`.
    """
    symbols = DeviceSupportSymbols.load(root, index_dir)
    if not symbols.has_shared_cache_images:
        try:
            return SharedCacheSymbols.load(root)
        except ValueError as e:
            logger.debug(f"No shared cache to read instead of the images of {root}: {e}")
    return symbols


def get_device_support_path(
    product_type: str, product_version: str, product_build_version: str, root: Optional[Path] = None
) -> Path:
    """Get the Xcode DeviceSupport directory of a device, e.g. ``iPhone17,3 26.4 (23E246)``."""
    if root is None:
        root = DEVICE_SUPPORT_ROOT.expanduser()
    return root / f"{product_type} {product_version} ({product_build_version})"


def find_device_support_symbols(
    product_type: str, product_build_version: str, product_version: Optional[str] = None, root: Optional[Path] = None
) -> Optional[Path]:
    """
    Get the ``Symbols`` directory of the Xcode DeviceSupport of a device, if it exists.

    :param product_version: Narrows the search down to one directory. A product type and a build
        already tell a firmware apart, so it may be omitted when unknown.
    """
    if root is None:
        root = DEVICE_SUPPORT_ROOT.expanduser()
    if product_version is not None:
        candidates = [get_device_support_path(product_type, product_version, product_build_version, root)]
    else:
        prefix = f"{product_type} "
        suffix = f" ({product_build_version})"
        try:
            candidates = sorted(
                entry for entry in root.iterdir() if entry.name.startswith(prefix) and entry.name.endswith(suffix)
            )
        except OSError:
            return None
    for candidate in candidates:
        symbols = candidate / "Symbols"
        if symbols.is_dir():
            return symbols
    return None
