"""Model of the node #115 tagged-value widening conversion at
0x57ae540 (FDE 0x57ae540..0x57ae642, 258 bytes).

Evidence and derivation: research/work-items/RE-001-value-widen-
57ae540-115/ (README.md, records.json, main.txt, table.txt,
callers.tsv, census.py, verify.py, differential.py).

The body is a leaf: it reads a tag byte at [rsi], indexes a
22-entry jump table of signed 32-bit offsets at 0x931abc in
.rodata (target = table + offset), and jumps.  There is no
bounds check: tags >= 22 are outside the contract the callers
uphold (see the packet README).  Each case writes an output tag
byte at [rdi] and, for payload cases, one payload field; no
other output bytes are written.  The cases, by input tag:

  in  read (offsets from rsi)        write (offsets from rdi)   out tag
  --  ---------------------------    ------------------------   -------
   0  byte  [1]                      byte  [1]                      0
   1  u8    [1]  zero-extend         u64   [8]                      1
   2  u16   [2]  zero-extend         u64   [8]                      1
   3  u32   [4]  zero-extend         u64   [8]                      1
   4  u64   [8]                      u64   [8]                      1
   5  i8    [1]  sign-extend         i64   [8]                      2
   6  i16   [2]  sign-extend         i64   [8]                      2
   7  i32   [4]  sign-extend         i64   [8]                      2
   8  u64   [8]  bits reinterpreted  i64   [8]                      2
   9  f32   [4]  cvtss2sd            f64   [8]                      3
  10  f64   [8]                      f64   [8]                      3
  11  u32   [4]                      u32   [4]                      4
  12  16B   [16]                     16B   [8]                      5
  13  16B   [8]                      16B   [8]                      5
  14  16B   [16]                     16B   [8]                      6
  15  16B   [8]                      16B   [8]                      6
  16  -                              -                              8
  17  -                              -                              8
  18  -                              -                              7
  19  -                              -                              9
  20  -                              -                             10
  21  -                              -                             11

rax on exit is a case-dependent residue (payload cases: the
stored 64-bit value with its low byte replaced by the output
tag; cases that never reload rax keep the jump target address
with its low byte replaced by the output tag; input tag 0
returns 0).  No sampled caller reads rax; the value is modeled
anyway so the differential test can check it bit-for-bit.

widen() below is a direct transcription of the body.  The
model-only ValueError for tags >= 22 (or short buffers) is a
guard of this Python model, not a claim about the binary: the
binary performs no check.
"""

import struct

__all__ = ["widen", "OUT_TAGS", "CASE_ADDRS", "TABLE_ADDR"]

TABLE_ADDR = 0x931ABC
BODY_ADDR = 0x57AE540

# Jump-table targets in input-tag order, read from the binary
# (packet table.txt / records.json).
CASE_ADDRS = [
    0x57AE5D0, 0x57AE5DC, 0x57AE59D, 0x57AE5B7, 0x57AE570,
    0x57AE5E9, 0x57AE604, 0x57AE5C3, 0x57AE621, 0x57AE58A,
    0x57AE612, 0x57AE565, 0x57AE57D, 0x57AE5F7, 0x57AE558,
    0x57AE5AA, 0x57AE553, 0x57AE553, 0x57AE638, 0x57AE63D,
    0x57AE62E, 0x57AE633,
]

OUT_TAGS = [
    0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3,
    4, 5, 5, 6, 6, 8, 8, 7, 9, 10, 11,
]

_MASK64 = (1 << 64) - 1


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_int(BODY_ADDR, "body addr", 1 << 512, -(1 << 512))
    _exact_list(CASE_ADDRS, "case addrs")
    _exact_pinned(CASE_ADDRS, "case addrs")
    _exact_list(OUT_TAGS, "out tags")
    _exact_pinned(OUT_TAGS, "out tags")
    _exact_int(TABLE_ADDR, "table addr", 1 << 512, -(1 << 512))
    _exact_int(_MASK64, " mask64", 1 << 512, -(1 << 512))

def _residue(value, out_tag):
    """rax after `mov al, out_tag` on a fully loaded rax."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(out_tag, "out_tag", 1 << 512, -(1 << 512))
    return ((value & ~0xFF) | out_tag) & _MASK64


def _dispatch_residue(case_addr, out_tag):
    """rax when a case never reloads rax after the computed jump:
    it still holds the case address from the dispatch."""
    _exact_int(case_addr, "case_addr", 1 << 512, -(1 << 512))
    _exact_int(out_tag, "out_tag", 1 << 512, -(1 << 512))
    return ((case_addr & ~0xFF) | out_tag) & _MASK64


def widen(inp, out):
    """Apply the conversion at 0x57ae540.

    inp: bytes-like, the input slot; must expose at least the
    bytes the selected case reads (32 bytes covers every case).
    out: bytearray, the output slot; must be at least 24 bytes.
    Only the case's documented write set is mutated.
    Returns the rax residue (int).
    Raises ValueError for an out-of-contract tag (model guard
    only; the binary itself performs no bounds check).
    """
    if type(inp) not in (bytes, bytearray, memoryview):
        raise ValueError("inp must be an exact bytes-like buffer")
    if type(out) not in (bytearray, memoryview):
        raise ValueError("out must be an exact writable buffer")
    _exact_tables()
    # Both slots are raw byte buffers: list spellings refuse and a
    # multi-byte-format memoryview is measured in underlying bytes,
    # not elements. The output must be writable.
    if not isinstance(inp, (bytes, bytearray, memoryview)):
        raise ValueError("input slot must be a byte buffer")
    inp = bytes(inp)
    if not isinstance(out, (bytearray, memoryview)):
        raise ValueError("output slot must be a writable byte buffer")
    try:
        out = memoryview(out).cast("B")
    except (TypeError, ValueError):
        raise ValueError("output slot must be a writable byte buffer")
    if out.readonly:
        raise ValueError("output slot must be a writable byte buffer")
    if len(inp) < 32:
        raise ValueError("input slot must expose 32 bytes")
    if len(out) < 24:
        raise ValueError("output slot must expose 24 bytes")
    tag = inp[0]
    if tag >= 22:
        raise ValueError("tag %d outside the 22-case table" % tag)

    if tag == 0:
        out[1] = inp[1]
        out[0] = 0
        return 0
    if tag == 1:
        value = inp[1]
        struct.pack_into("<Q", out, 8, value)
        out[0] = 1
        return _residue(value, 1)
    if tag == 2:
        value = struct.unpack_from("<H", inp, 2)[0]
        struct.pack_into("<Q", out, 8, value)
        out[0] = 1
        return _residue(value, 1)
    if tag == 3:
        value = struct.unpack_from("<I", inp, 4)[0]
        struct.pack_into("<Q", out, 8, value)
        out[0] = 1
        return _residue(value, 1)
    if tag == 4:
        value = struct.unpack_from("<Q", inp, 8)[0]
        struct.pack_into("<Q", out, 8, value)
        out[0] = 1
        return _residue(value, 1)
    if tag == 5:
        value = struct.unpack_from("<b", inp, 1)[0] & _MASK64
        struct.pack_into("<Q", out, 8, value)
        out[0] = 2
        return _residue(value, 2)
    if tag == 6:
        value = struct.unpack_from("<h", inp, 2)[0] & _MASK64
        struct.pack_into("<Q", out, 8, value)
        out[0] = 2
        return _residue(value, 2)
    if tag == 7:
        value = struct.unpack_from("<i", inp, 4)[0] & _MASK64
        struct.pack_into("<Q", out, 8, value)
        out[0] = 2
        return _residue(value, 2)
    if tag == 8:
        value = struct.unpack_from("<Q", inp, 8)[0]
        struct.pack_into("<Q", out, 8, value)
        out[0] = 2
        return _residue(value, 2)
    if tag == 9:
        f32 = struct.unpack_from("<f", inp, 4)[0]
        struct.pack_into("<d", out, 8, f32)
        out[0] = 3
        return _dispatch_residue(CASE_ADDRS[9], 3)
    if tag == 10:
        out[8:16] = inp[8:16]
        out[0] = 3
        return _dispatch_residue(CASE_ADDRS[10], 3)
    if tag == 11:
        value = struct.unpack_from("<I", inp, 4)[0]
        struct.pack_into("<I", out, 4, value)
        out[0] = 4
        return _residue(value, 4)
    if tag == 12:
        out[8:24] = inp[16:32]
        out[0] = 5
        return _dispatch_residue(CASE_ADDRS[12], 5)
    if tag == 13:
        out[8:24] = inp[8:24]
        out[0] = 5
        return _dispatch_residue(CASE_ADDRS[13], 5)
    if tag == 14:
        out[8:24] = inp[16:32]
        out[0] = 6
        return _dispatch_residue(CASE_ADDRS[14], 6)
    if tag == 15:
        out[8:24] = inp[8:24]
        out[0] = 6
        return _dispatch_residue(CASE_ADDRS[15], 6)
    # Unit cases: only the output tag byte is written.
    out_tag = OUT_TAGS[tag]
    out[0] = out_tag
    return _dispatch_residue(CASE_ADDRS[tag], out_tag)
