"""Python model of node #115 routine 0x5d55870: three-buffer teardown.

The routine takes one object pointer, returns nothing, and frees four
fields in a fixed order. It writes nothing back to the object. The
model records the observable frees in order; it does not model the
contents of the buffers or the internals of the release helper
0x5d350c0 (pinned by call shape only; its contract is established
in the RE-001 derived-destructor packet for the same address).

Buffer rule (all three buffers): a null begin pointer skips that
buffer only; otherwise the sized delete is (begin, end - begin),
including size 0 for an empty but non-null buffer.
"""

MASK64 = (1 << 64) - 1


def _check_pointer(name, value):
    if not isinstance(value, int) or isinstance(value, bool) \
            or not 0 <= value <= MASK64:
        raise ValueError(
            "%s must be an unsigned 64-bit integer" % name)


def teardown(buf_a, buf_b, buf_c, ref48):
    """Return the ordered list of observable frees.

    Each buf is (begin, end). None and integer zero represent a null
    pointer. A non-null ref48 identifies the refcounted field.
    A free is ("sized_delete", buffer_name, begin, size) or
    ("release", ref48).
    """
    # Integer and range checks are model preconditions. The actual
    # routine performs an unchecked qword subtraction on each live pair.
    buffers = []
    for name, buf in (("A", buf_a), ("B", buf_b), ("C", buf_c)):
        begin, end = buf
        if begin is None:
            continue
        _check_pointer("buffer %s begin" % name, begin)
        if begin == 0:
            continue
        _check_pointer("buffer %s end" % name, end)
        if end < begin:
            raise ValueError(
                "buffer %s end is below its begin" % name)
        buffers.append((name, begin, end))
    frees = [("sized_delete", name, begin, end - begin)
             for name, begin, end in buffers]
    if ref48 is not None and not (type(ref48) is int and ref48 == 0):
        frees.append(("release", ref48))
    return frees
