"""
Input loading: turn whatever the developer has into a list of scripts with a
known execution context.

Supported, with no Roblox install and no third-party packages:
  * a directory of .luau/.lua files (Rojo-style), using the Rojo project file
    when present to learn where each folder lives in the DataModel;
  * XML places/models (.rbxlx/.rbxmx);
  * binary places/models (.rbxl/.rbxm) -- the format Studio saves by default.

Nothing here executes code or touches the network.
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

SERVER, CLIENT, MODULE = "server", "client", "module"


@dataclass
class Script:
    path: str  # display path: file path, or Instance ancestry inside a place
    source: str
    context: str  # SERVER / CLIENT / MODULE
    class_name: str = "ModuleScript"


class InputError(Exception):
    pass


CLIENT_CONTAINERS = (
    "starterplayerscripts",
    "startercharacterscripts",
    "starterplayer",
    "startergui",
    "starterpack",
    "replicatedfirst",
)
SERVER_CONTAINERS = ("serverscriptservice", "serverstorage")
SKIP_DIRS = {
    ".git", "node_modules", "Packages", "ServerPackages", "DevPackages",
    "__pycache__", "_Index", ".vscode", "dist", "build",
}


def _context_from_location(location: str, default: str) -> str:
    """Infer context from a DataModel-ish path (case-insensitive)."""
    parts = [p for p in location.lower().replace("\\", "/").split("/") if p]
    for part in parts:
        if part in SERVER_CONTAINERS or part == "server":
            return SERVER
        if part in CLIENT_CONTAINERS or part == "client":
            return CLIENT
    return default


# --------------------------------------------------------------------------- #
# Directories (Rojo)
# --------------------------------------------------------------------------- #

def _rojo_mounts(root: str) -> List[Tuple[str, str]]:
    """Read *.project.json files and return [(fs_path, datamodel_path)]."""
    mounts: List[Tuple[str, str]] = []
    try:
        names = [n for n in os.listdir(root) if n.endswith(".project.json")]
    except OSError:
        return mounts
    for name in names:
        try:
            with open(os.path.join(root, name), "r", encoding="utf-8") as fh:
                project = json.load(fh)
        except (OSError, ValueError):
            continue

        def walk(node, dm_path):
            if not isinstance(node, dict):
                return
            fs = node.get("$path")
            if isinstance(fs, str):
                mounts.append((os.path.normpath(os.path.join(root, fs)), dm_path))
            for key, child in node.items():
                if not key.startswith("$"):
                    walk(child, f"{dm_path}/{key}" if dm_path else key)

        walk(project.get("tree"), "")
    mounts.sort(key=lambda m: len(m[0]), reverse=True)  # most specific first
    return mounts


def _file_context(rel: str, full: str, mounts: List[Tuple[str, str]]) -> Tuple[str, str]:
    low = rel.lower()
    if low.endswith((".server.luau", ".server.lua")):
        return SERVER, "Script"
    if low.endswith((".client.luau", ".client.lua")):
        return CLIENT, "LocalScript"
    for fs, dm in mounts:
        if full == fs or full.startswith(fs + os.sep):
            ctx = _context_from_location(dm, MODULE)
            if ctx != MODULE:
                return ctx, "ModuleScript"
            break
    return _context_from_location(rel, MODULE), "ModuleScript"


def load_directory(root: str) -> List[Script]:
    root = os.path.abspath(root)
    mounts = _rojo_mounts(root)
    scripts: List[Script] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if not name.endswith((".luau", ".lua")) or name.endswith((".d.luau", ".d.lua")):
                continue
            full = os.path.join(dirpath, name)
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    source = fh.read()
            except OSError:
                continue
            rel = os.path.relpath(full, root)
            context, cls = _file_context(rel, full, mounts)
            scripts.append(Script(rel, source, context, cls))
    return scripts


# --------------------------------------------------------------------------- #
# XML places/models
# --------------------------------------------------------------------------- #

def _script_context(class_name: str, run_context: Optional[int], ancestry: str) -> str:
    if class_name == "LocalScript":
        return CLIENT
    if class_name == "Script":
        if run_context == 2:  # Enum.RunContext.Client
            return CLIENT
        if run_context == 1:  # Enum.RunContext.Server
            return SERVER
        return _context_from_location(ancestry, SERVER)  # Legacy
    return _context_from_location(ancestry, MODULE)


def load_xml(path: str) -> List[Script]:
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise InputError(f"{path}: not a readable Roblox XML file ({exc})")
    scripts: List[Script] = []

    def walk(node, ancestry):
        for item in node:
            if item.tag.split("}")[-1] != "Item":
                continue
            class_name = item.get("class", "")
            name, source, run_context = class_name, None, None
            for props in item:
                if props.tag.split("}")[-1] != "Properties":
                    continue
                for prop in props:
                    pname = prop.get("name", "")
                    if pname == "Name":
                        name = (prop.text or "").strip() or class_name
                    elif pname == "Source":
                        source = prop.text or ""
                    elif pname == "RunContext":
                        try:
                            run_context = int((prop.text or "0").strip())
                        except ValueError:
                            run_context = None
            here = f"{ancestry}/{name}" if ancestry else name
            if class_name in ("Script", "LocalScript", "ModuleScript") and source:
                scripts.append(
                    Script(here, source, _script_context(class_name, run_context, here), class_name)
                )
            walk(item, here)

    walk(root, "")
    return scripts


# --------------------------------------------------------------------------- #
# Binary places/models
# --------------------------------------------------------------------------- #

_MAGIC = b"<roblox!\x89\xff\x0d\x0a\x1a\x0a"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def _lz4_block(data: bytes, out_len: int) -> bytes:
    """Decompress one raw LZ4 block (pure Python)."""
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        token = data[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = data[i]
                i += 1
                lit += b
                if b != 255:
                    break
        out += data[i : i + lit]
        i += lit
        if i >= n:
            break
        offset = data[i] | (data[i + 1] << 8)
        i += 2
        length = token & 15
        if length == 15:
            while True:
                b = data[i]
                i += 1
                length += b
                if b != 255:
                    break
        length += 4
        if offset == 0:
            raise InputError("corrupt LZ4 data (zero offset)")
        start = len(out) - offset
        if offset >= length:
            out += out[start : start + length]
        else:  # overlapping copy: repeat the window
            chunk = bytes(out[start:])
            reps, rem = divmod(length, offset)
            out += chunk * reps + chunk[:rem]
    if out_len and len(out) != out_len:
        raise InputError("corrupt LZ4 data (length mismatch)")
    return bytes(out)


def _zstd(data: bytes, out_len: int) -> bytes:
    try:
        from compression import zstd as _z  # Python 3.14+

        return _z.decompress(data)
    except ImportError:
        pass
    try:
        import zstandard  # optional third-party

        return zstandard.ZstdDecompressor().decompress(data, max_output_size=out_len or 1 << 31)
    except ImportError:
        pass
    exe = shutil.which("zstd")
    if exe:
        proc = subprocess.run([exe, "-d", "-c", "-q"], input=data, capture_output=True)
        if proc.returncode == 0:
            return proc.stdout
    raise InputError(
        "this file uses zstd-compressed chunks. Install the `zstd` command or the "
        "`zstandard` Python package, use Python 3.14+, or save the place as .rbxlx."
    )


def _interleaved_i32(buf: bytes, pos: int, count: int) -> Tuple[List[int], int]:
    """Read `count` byte-interleaved, zigzag-encoded big-endian int32s."""
    end = pos + count * 4
    block = buf[pos:end]
    values = []
    for k in range(count):
        raw = (block[k] << 24) | (block[count + k] << 16) | (block[2 * count + k] << 8) | block[3 * count + k]
        values.append((raw >> 1) ^ -(raw & 1))
    return values, end


def _read_string(buf: bytes, pos: int) -> Tuple[bytes, int]:
    (length,) = struct.unpack_from("<I", buf, pos)
    pos += 4
    return buf[pos : pos + length], pos + length


def load_binary(path: str) -> List[Script]:
    with open(path, "rb") as fh:
        data = fh.read()
    if not data.startswith(_MAGIC):
        raise InputError(f"{path}: not a Roblox binary place/model file")

    pos = 32
    classes: Dict[int, Tuple[str, List[int]]] = {}  # class index -> (name, referents)
    names: Dict[int, str] = {}
    sources: Dict[int, str] = {}
    run_contexts: Dict[int, int] = {}
    parents: Dict[int, int] = {}
    script_classes = ("Script", "LocalScript", "ModuleScript")

    while pos + 16 <= len(data):
        chunk_name = data[pos : pos + 4]
        comp_len, raw_len = struct.unpack_from("<II", data, pos + 4)
        pos += 16
        if comp_len == 0:
            body = data[pos : pos + raw_len]
            pos += raw_len
        else:
            payload = data[pos : pos + comp_len]
            pos += comp_len
            # Decompression is the slow part: skip chunks we never read.
            if chunk_name not in (b"INST", b"PROP", b"PRNT"):
                continue
            if payload.startswith(_ZSTD_MAGIC):
                body = _zstd(payload, raw_len)
            else:
                body = _lz4_block(payload, raw_len)

        if chunk_name == b"INST":
            (class_index,) = struct.unpack_from("<I", body, 0)
            class_name, p = _read_string(body, 4)
            p += 1  # object format
            (count,) = struct.unpack_from("<I", body, p)
            deltas, _ = _interleaved_i32(body, p + 4, count)
            referents, acc = [], 0
            for d in deltas:
                acc += d
                referents.append(acc)
            classes[class_index] = (class_name.decode("utf-8", "replace"), referents)

        elif chunk_name == b"PROP":
            (class_index,) = struct.unpack_from("<I", body, 0)
            prop_name, p = _read_string(body, 4)
            if class_index not in classes:
                continue
            class_name, referents = classes[class_index]
            type_id = body[p]
            p += 1
            if prop_name == b"Name" and type_id == 0x01:
                for ref in referents:
                    value, p = _read_string(body, p)
                    names[ref] = value.decode("utf-8", "replace")
            elif prop_name == b"Source" and type_id == 0x01 and class_name in script_classes:
                for ref in referents:
                    value, p = _read_string(body, p)
                    sources[ref] = value.decode("utf-8", "replace")
            elif prop_name == b"RunContext" and type_id == 0x12 and class_name == "Script":
                count = len(referents)
                block = body[p : p + count * 4]
                for k, ref in enumerate(referents):
                    run_contexts[ref] = (
                        (block[k] << 24) | (block[count + k] << 16) | (block[2 * count + k] << 8) | block[3 * count + k]
                    )

        elif chunk_name == b"PRNT":
            (count,) = struct.unpack_from("<I", body, 1)
            child_deltas, p = _interleaved_i32(body, 5, count)
            parent_deltas, _ = _interleaved_i32(body, p, count)
            child = parent = 0
            for cd, pd in zip(child_deltas, parent_deltas):
                child += cd
                parent += pd
                parents[child] = parent

        elif chunk_name == b"END\x00":
            break

    class_of = {ref: name for name, refs in classes.values() for ref in refs}

    def ancestry(ref: int) -> str:
        parts, seen = [], set()
        while ref in names and ref not in seen:
            seen.add(ref)
            parts.append(names[ref])
            ref = parents.get(ref, -1)
        return "/".join(reversed(parts))

    scripts: List[Script] = []
    for ref, source in sources.items():
        if not source:
            continue
        class_name = class_of.get(ref, "ModuleScript")
        where = ancestry(ref)
        scripts.append(
            Script(where, source, _script_context(class_name, run_contexts.get(ref), where), class_name)
        )
    scripts.sort(key=lambda s: s.path)
    return scripts


# --------------------------------------------------------------------------- #

def load_input(path: str) -> List[Script]:
    if os.path.isdir(path):
        return load_directory(path)
    if not os.path.exists(path):
        raise InputError(f"{path}: no such file or directory")
    low = path.lower()
    if low.endswith((".rbxl", ".rbxm")):
        return load_binary(path)
    if low.endswith((".rbxlx", ".rbxmx")):
        return load_xml(path)
    if low.endswith((".luau", ".lua")):
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            source = fh.read()
        context, cls = _file_context(os.path.basename(path), os.path.abspath(path), [])
        return [Script(path, source, context, cls)]
    # Unknown extension: sniff the content.
    with open(path, "rb") as fh:
        head = fh.read(16)
    if head.startswith(_MAGIC):
        return load_binary(path)
    if head.lstrip().startswith(b"<roblox"):
        return load_xml(path)
    raise InputError(f"{path}: expected a folder, a .luau file, or a .rbxl/.rbxlx/.rbxm/.rbxmx file")
