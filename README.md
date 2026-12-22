# apple-symbols

Turn addresses of Apple devices into symbol names, in pure Python:

- **Userland**: against an Xcode `DeviceSupport` `Symbols` tree, which holds the dyld shared cache of a
  device split into one Mach-O per image, or against the cache itself as the device holds it.
- **Kernel**: against a kernelcache. Released kernelcaches are stripped, so naming their functions
  takes [`ipsw`](https://github.com/blacktop/ipsw) and its
  [symbolication signatures](https://github.com/blacktop/symbolicator).

It only reads files: getting the symbols of a device onto the host is up to tools such as Xcode or
`pymobiledevice3 developer fetch-symbols download`.

## Installation

```shell
python3 -m pip install apple-symbols
```

## Usage

```python
from apple_symbols import DeviceSupportSymbols, find_device_support_symbols

# ~/Library/Developer/Xcode/iOS DeviceSupport/iPhone17,3 26.4 (23E246)/Symbols
root = find_device_support_symbols("iPhone17,3", "23E246")
symbols = DeviceSupportSymbols.load(root)

# By the UUID of an image and an offset into it, as crash reports give
image = symbols.image_by_uuid("11111111-2222-3333-4444-555555555555")
print(symbols.symbolicate(image, image.vmaddr + 0x1234))  # (symbol name, offset from it) or None

# By an unslid address of the shared cache
image = symbols.image_by_address(0x180012345)
```

Apple ships some images of the shared cache with no local symbols at all. The functions of such an
image which implement Objective-C methods are named after its Objective-C metadata instead, e.g.
`-[APSigningAuthority setupWithCompletion:completion:]`; its other functions stay unnamed.

C++ names are demangled (`Foo::bar(int)`, not `_ZN3Foo3barEi`), by everything here which names an address.
Set `APPLE_SYMBOLS_DEMANGLE=0` in the environment to get them as the symbol tables hold them. `demangle()`
does the same to a name from elsewhere. macOS and Linux do it with their C++ runtime. Windows
uses a pure Python demangler, which leaves some names mangled.

Splitting a cache into such a tree takes Xcode. `SharedCacheSymbols` reads a cache which was not
split instead (the main file, its sub caches and its `.symbols` file, as downloaded from a device),
on any OS, and names the same functions. `load_device_symbols()` reads whichever of the two a tree holds:

```python
from pathlib import Path

from apple_symbols import SharedCacheSymbols, load_device_symbols

# The main file of the cache, or a directory holding it
symbols = SharedCacheSymbols.load(Path("downloaded"))
# The images of a tree, or its cache when it was not split
symbols = load_device_symbols(root)
```

Only a cache which has a `.symbols` file next to it (iOS 15 and later) gets its local symbols read; the
images of an older one are named by what they export.

```python
from pathlib import Path

from apple_symbols import KernelSymbols

kernel = KernelSymbols.load(Path("kernelcache.release.iphone17"), signatures=Path("symbolicator/kernel"))
image = kernel.image_by_uuid("12121212-3434-5656-7878-909090909090")
print(image.name, kernel.symbolicate(image.text_exec + 0x1234))  # addresses are unslid
```

### From a symbolicator server

[symbolicator-server](https://github.com/netanelc305/symbolicator-server) holds the symbols of scanned
IPSWs. `pip install apple-symbols[remote]`; the classes have the same methods as the local ones
(`UserlandSymbolSource`, `KernelSymbolSource`):

```python
from symbolicator_server.client import SymbolicatorClient

from apple_symbols.remote import RemoteDeviceSymbols, RemoteKernelSymbols

client = SymbolicatorClient.connect("http://localhost:3993")
symbols = RemoteDeviceSymbols.for_build(client, "iPhone17,3", "23E246")
kernel = RemoteKernelSymbols.for_kernelcache(client, "12121212-3434-5656-7878-909090909090")
# a stackshot does not tell its kernelcache, only its kernel images
kernel = RemoteKernelSymbols.for_build(client, "iPhone17,3", "23E246", image_uuids)
```

Those fetch the list of every image up front, and every function of an image the first time an
address in it is looked up: megabytes to name a few frames. A `RemoteQuery` names all the frames of
a report with one request instead. Run what names them twice: first with its `userland` and `kernel`,
which name nothing and only note what they are asked, then with what `fetch()` gets for all of it.

```python
from apple_symbols.remote import RemoteQuery

query = RemoteQuery(client, "iPhone17,3", "23E246")
name_frames(report, query.userland, query.kernel)  # names nothing yet
name_frames(report, *query.fetch())
```

Indexing a tree or a kernelcache takes a while, so the result is kept in
`$XDG_CACHE_HOME/apple-symbols` (`~/.cache/apple-symbols` by default) and reused until the files
change. Both `load()` methods take an `index_dir` to keep it elsewhere.

`apple_symbols.testing` builds minimal Mach-O files, filesets and shared caches, for testing code which
symbolicates.
