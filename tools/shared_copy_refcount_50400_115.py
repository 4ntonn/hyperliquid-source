"""Python model of node #115 routine 0x5d50400 (RE-001 shared copy).

The routine takes a destination pointer in rdi and a source pointer in
rsi, copies exactly 16 bytes, and then, when the copied record's
second qword is non-null, increments the dword at that target's +0x08
slot by one. The copy source is the record at (rsi) by default, or the
record at (rsi + 0x20) when the selector at (rsi + 0x10) is non-null
and the byte at selector + 0x68 is nonzero. The increment is a plain
add when the flag byte reached through the pointer held at 0x64ed290
is nonzero, and a locked add when that flag byte is zero; both add
exactly one, modulo 2**32.

A source is a dict with "base" (16 bytes), "alt" (16 bytes) and
"selector" (None, or a dict with "byte_68" 0/1). A control target is
a dict with "count" (the dword at +0x08) and any other fields, which
the routine never touches. The copied record's second qword is
modelled as the control target itself or None: copy_shared returns
(dest_bytes, ops), where ops records ("copy", "base"|"alt") and, when
a control target is present, ("add"|"lock_add", target, new_count).
A record that is not exactly 16 bytes is rejected with ValueError.
The selector value is the byte at selector + 0x68 and the count is
the dword at the target's +0x08, both read at native width: bits
above the byte/dword never participate. Bool/non-integer selector
or count inputs are still refused.
"""

RECORD_BYTES = 16
UINT32_MAX = 2 ** 32 - 1


def _check_record(name, value):
    if not isinstance(value, (bytes, bytearray)) \
            or len(value) != RECORD_BYTES:
        raise ValueError("%s record must be exactly %d bytes"
                         % (name, RECORD_BYTES))
    return bytes(value)


def _byte(value):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("byte_68 must be an integer byte 0..255")
    return value & 0xFF


def _count(value):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("count must be an unsigned 32-bit integer")
    return value & UINT32_MAX


def _copy(source):
    selector = source["selector"]
    if selector is not None and _byte(selector["byte_68"]) != 0:
        dest = _check_record("alt", source["alt"])
        kind = "alt"
    else:
        dest = _check_record("base", source["base"])
        kind = "base"
    return dest, [("copy", kind)]


def _increment(ops, control, flag_nonzero):
    count = (_count(control["count"]) + 1) & UINT32_MAX
    control["count"] = count
    ops.append(("add" if flag_nonzero else "lock_add", control, count))


def copy_shared(source, control, flag_nonzero):
    """Trace the copy with an already resolved control and flag condition."""
    dest, ops = _copy(source)
    if control is not None:
        _increment(ops, control, flag_nonzero)
    return dest, ops


def copy_shared_by_address(source, controls, flag_byte):
    """Resolve the copied pointer using an address-to-control mapping.

    The supplied flag byte represents the load through 0x64ed290.
    An unmapped nonzero pointer stops the model with KeyError.
    """
    dest, ops = _copy(source)
    # 0x5d5041d and 0x5d50458 both read back the destination's +8.
    address = int.from_bytes(dest[8:], "little")
    if address:
        if not isinstance(flag_byte, int) or isinstance(flag_byte, bool):
            raise ValueError("flag must be an integer")
        _increment(ops, controls[address], (flag_byte & 0xff) != 0)
    return dest, ops


def make_source(base, alt, selector_byte_68=None):
    """Build a source; selector_byte_68 None means a null selector."""
    selector = None if selector_byte_68 is None else {
        "byte_68": _byte(selector_byte_68)}
    return {"base": _check_record("base", base),
            "alt": _check_record("alt", alt), "selector": selector}
