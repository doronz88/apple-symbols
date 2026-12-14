"""Builders of minimal Mach-O files and dyld shared caches, for testing code which symbolicates."""

import struct
import uuid
from pathlib import Path
from typing import Any, Optional

from apple_symbols.macho import (
    LC_FILESET_ENTRY,
    LC_FUNCTION_STARTS,
    LC_SEGMENT_64,
    LC_SYMTAB,
    LC_UUID,
    MH_MAGIC_64,
    FilesetEntryCommand,
    LinkeditDataCommand,
    LoadCommand,
    MachHeader64,
    Nlist64,
    SegmentCommand64,
    SymtabCommand,
    UuidCommand,
)

CPU_TYPE_ARM64 = 0x0100000C
MH_DYLIB = 6
MH_FILESET = 12
N_SECT_EXT = 0x0F
N_FUN = 0x24
VM_PROT_READ_EXECUTE = 5

FILESET_ENTRY_SPACING = 0x1000


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def build_macho(
    image_uuid: str,
    vmaddr: int,
    vmsize: int,
    symbols: dict[str, int],
    functions: list[int],
    file_offset: int = 0,
    text_exec: int = 0,
) -> bytes:
    """
    Build a Mach-O holding just the load commands and tables which symbolication reads.

    :param file_offset: Where the Mach-O gets placed in its file, for one held by a fileset.
    :param text_exec: Offset of a `__TEXT_EXEC` segment to add, as kernel images have.
    """
    strings = b"\x00"
    nlists = b""
    for name, offset in symbols.items():
        nlists += Nlist64(n_strx=len(strings), n_type=N_SECT_EXT, n_sect=1, n_desc=0, n_value=vmaddr + offset).build()
        strings += name.encode() + b"\x00"
    # A debugging (stab) entry, which is not a symbol of the image
    nlists += Nlist64(n_strx=0, n_type=N_FUN, n_sect=1, n_desc=0, n_value=vmaddr + 0x30).build()
    function_starts = b"".join(_uleb128(function - previous) for previous, function in zip([0, *functions], functions))
    function_starts += b"\x00"

    segments = [("__TEXT", vmaddr)]
    if text_exec:
        segments.append(("__TEXT_EXEC", vmaddr + text_exec))
    sizeofcmds = (
        SegmentCommand64.SIZE * len(segments) + UuidCommand.SIZE + SymtabCommand.SIZE + LinkeditDataCommand.SIZE
    )
    symoff = file_offset + MachHeader64.SIZE + sizeofcmds
    stroff = symoff + len(nlists)
    text, *others = (
        SegmentCommand64(
            cmd=LC_SEGMENT_64,
            cmdsize=SegmentCommand64.SIZE,
            segname=segname,
            vmaddr=segment_vmaddr,
            vmsize=vmsize,
            maxprot=VM_PROT_READ_EXECUTE,
            initprot=VM_PROT_READ_EXECUTE,
        ).build()
        for segname, segment_vmaddr in segments
    )
    commands = text
    commands += UuidCommand(cmd=LC_UUID, cmdsize=UuidCommand.SIZE, uuid=uuid.UUID(image_uuid)).build()
    commands += SymtabCommand(
        cmd=LC_SYMTAB,
        cmdsize=SymtabCommand.SIZE,
        symoff=symoff,
        nsyms=len(nlists) // Nlist64.SIZE,
        stroff=stroff,
        strsize=len(strings),
    ).build()
    commands += LinkeditDataCommand(
        cmd=LC_FUNCTION_STARTS,
        cmdsize=LinkeditDataCommand.SIZE,
        dataoff=stroff + len(strings),
        datasize=len(function_starts),
    ).build()
    commands += b"".join(others)
    header = MachHeader64(
        magic=MH_MAGIC_64,
        cputype=CPU_TYPE_ARM64,
        cpusubtype=2,
        filetype=MH_DYLIB,
        ncmds=4 + len(others),
        sizeofcmds=len(commands),
    ).build()
    return header + commands + nlists + strings + function_starts


def build_fileset(entries: list[tuple[str, dict[str, Any]]]) -> bytes:
    """
    Build a fileset, which is what a kernelcache is.

    :param entries: Name of every Mach-O it holds and the arguments :func:`build_macho` takes to
        build it, apart from `file_offset`. Each has to fit in `FILESET_ENTRY_SPACING` bytes.
    """
    offsets = [FILESET_ENTRY_SPACING * (index + 1) for index in range(len(entries))]
    commands = b""
    for (name, arguments), offset in zip(entries, offsets):
        entry_id = name.encode() + b"\x00"
        entry_id += b"\x00" * (-len(entry_id) % 8)
        commands += FilesetEntryCommand(
            cmd=LC_FILESET_ENTRY,
            cmdsize=FilesetEntryCommand.SIZE + len(entry_id),
            vmaddr=arguments["vmaddr"],
            fileoff=offset,
            entry_id_offset=FilesetEntryCommand.SIZE,
        ).build()
        commands += entry_id
    header = MachHeader64(
        magic=MH_MAGIC_64,
        cputype=CPU_TYPE_ARM64,
        cpusubtype=2,
        filetype=MH_FILESET,
        ncmds=len(entries),
        sizeofcmds=len(commands),
    ).build()
    data = header + commands
    for (_name, arguments), offset in zip(entries, offsets):
        macho = build_macho(**arguments, file_offset=offset)
        if len(macho) > FILESET_ENTRY_SPACING:
            raise ValueError(f"{_name} does not fit in a fileset entry")
        data = data.ljust(offset, b"\x00") + macho
    return data


CACHE_HEADER_SIZE = 0x200
CACHE_PAGE = 0x1000
# Where the symbol tables of the images of a built cache are mapped, from its base
CACHE_LINKEDIT = 0x40000000


def _cache_image(
    macho: bytes, file_offset: int, linkedit_vmaddr: int
) -> tuple[bytes, list[tuple[int, int, int]], bytes]:
    """
    Make a Mach-O file an image of a cache: its offsets become those of the file of the cache, and its
    tables get the `__LINKEDIT` segment which maps them.

    :returns: The image, the address, the size and the file offset of what it maps (its text first), and
        its `dyld_cache_image_text_info` but for the offset of its path.
    """
    header = MachHeader64.parse(macho[: MachHeader64.SIZE])
    # Everything following the load commands moves by the segment added to them
    shift = file_offset + SegmentCommand64.SIZE
    commands = bytearray()
    mappings: list[tuple[int, int, int]] = []
    tables = len(macho)
    image_uuid = uuid.UUID(int=0)
    text_size = 0
    offset = MachHeader64.SIZE
    for _ in range(header.ncmds):
        load_command = LoadCommand.parse(macho[offset : offset + LoadCommand.SIZE])
        command = bytearray(macho[offset : offset + load_command.cmdsize])
        offset += load_command.cmdsize
        if load_command.cmd == LC_SEGMENT_64:
            segment = SegmentCommand64.parse(bytes(command[: SegmentCommand64.SIZE]))
            if segment.segname == "__TEXT":
                # The text of an image starts with its header
                segment.fileoff = file_offset
                text_size = segment.vmsize
                mappings.insert(
                    0, (segment.vmaddr, MachHeader64.SIZE + header.sizeofcmds + SegmentCommand64.SIZE, file_offset)
                )
            elif segment.filesize:
                segment.fileoff += shift
                mappings.append((segment.vmaddr, segment.filesize, segment.fileoff))
            command[: SegmentCommand64.SIZE] = segment.build()
        elif load_command.cmd == LC_UUID:
            image_uuid = UuidCommand.parse(bytes(command)).uuid
        elif load_command.cmd == LC_SYMTAB:
            symtab = SymtabCommand.parse(bytes(command))
            tables = min(tables, symtab.symoff)
            symtab.symoff += shift
            symtab.stroff += shift
            command[:] = symtab.build()
        elif load_command.cmd == LC_FUNCTION_STARTS:
            function_starts = LinkeditDataCommand.parse(bytes(command))
            function_starts.dataoff += shift
            command[:] = function_starts.build()
        commands += command
    commands += SegmentCommand64(
        cmd=LC_SEGMENT_64,
        cmdsize=SegmentCommand64.SIZE,
        segname="__LINKEDIT",
        vmaddr=linkedit_vmaddr,
        vmsize=len(macho) - tables,
        fileoff=tables + shift,
        filesize=len(macho) - tables,
    ).build()
    mappings.append((linkedit_vmaddr, len(macho) - tables, tables + shift))
    header.ncmds += 1
    header.sizeofcmds = len(commands)
    text_info = struct.pack("<16sQI", image_uuid.bytes, mappings[0][0], text_size)
    return header.build() + bytes(commands) + macho[offset:], mappings, text_info


def build_shared_cache(
    cache: Path,
    base: int,
    images: dict[str, bytes],
    local_symbols: Optional[dict[str, dict[str, int]]] = None,
) -> None:
    """
    Build a dyld shared cache with its symbols file next to it, as a device holds them.

    :param cache: The main file to write. The symbols file is named after it.
    :param base: The address the cache is mapped at.
    :param images: The Mach-O file of every image (as :func:`build_macho` builds, and as splitting the
        cache would get back), by its path on the device.
    :param local_symbols: The address of the symbols left out of the symbol table of an image, by the
        path of the image and by their names.
    """
    images_text = b""
    paths = b""
    contents = b""
    paths_offset = CACHE_HEADER_SIZE + 32 * (64 + len(images))
    contents_offset = paths_offset + sum(len(path) + 1 for path in images)
    contents_offset += -contents_offset % CACHE_PAGE
    # The header of a cache is mapped at its base
    mappings = [(base, contents_offset, 0)]
    addresses: dict[str, int] = {}
    for index, (path, macho) in enumerate(images.items()):
        image, image_mappings, text_info = _cache_image(
            macho, contents_offset + len(contents), base + CACHE_LINKEDIT + CACHE_PAGE * index
        )
        mappings += image_mappings
        addresses[path] = image_mappings[0][0]
        images_text += text_info + struct.pack("<I", paths_offset + len(paths))
        paths += path.encode() + b"\x00"
        contents += image + b"\x00" * (-len(image) % CACHE_PAGE)
    if len(mappings) > 64:
        raise ValueError("too many segments")
    header = bytearray(CACHE_HEADER_SIZE)
    header[:16] = b"dyld_v1  arm64e\x00"
    # mappingOffset and mappingCount, imagesTextOffset and imagesTextCount
    struct.pack_into("<2I", header, 0x10, CACHE_HEADER_SIZE, len(mappings))
    struct.pack_into("<2Q", header, 0x88, CACHE_HEADER_SIZE + 32 * 64, len(images))
    data = bytes(header) + b"".join(struct.pack("<3Q2I", *mapping, 0, 0) for mapping in mappings)
    data = data.ljust(CACHE_HEADER_SIZE + 32 * 64, b"\x00") + images_text + paths
    cache.write_bytes(data.ljust(contents_offset, b"\x00") + contents)

    strings = b"\x00"
    nlists = b""
    entries = b""
    for path, symbols in (local_symbols or {}).items():
        entries += struct.pack("<Q2I", addresses[path] - base, len(nlists) // Nlist64.SIZE, len(symbols))
        for name, address in symbols.items():
            # A local symbol: of a section, and not external
            nlists += Nlist64(n_strx=len(strings), n_type=0x0E, n_sect=1, n_desc=0, n_value=address).build()
            strings += name.encode() + b"\x00"
    info = struct.Struct("<6I")
    header = bytearray(CACHE_HEADER_SIZE)
    header[:16] = b"dyld_v1  arm64e\x00"
    struct.pack_into("<2I", header, 0x10, CACHE_HEADER_SIZE, 0)
    # localSymbolsOffset and localSymbolsSize
    struct.pack_into("<2Q", header, 0x48, CACHE_HEADER_SIZE, info.size + len(nlists) + len(strings) + len(entries))
    cache.with_name(cache.name + ".symbols").write_bytes(
        bytes(header)
        + info.pack(
            info.size,
            len(nlists) // Nlist64.SIZE,
            info.size + len(nlists),
            len(strings),
            info.size + len(nlists) + len(strings),
            len(entries) // 16,
        )
        + nlists
        + strings
        + entries
    )
