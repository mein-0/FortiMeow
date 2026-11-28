"""FortiGate HA cmdforha record builders.

7.x   : type 0x0a / seq 0x18 record, command at +0x9c.
8.0.2 : type 0x0a / opcode 0x18 record, command at +0xde (the raw 0x42 path needs none of this).
"""

MAGIC = 0x0C66
HDR = 0x9C


def _put(buf: bytearray, off: int, size: int, data: bytes) -> None:
    if len(data) > size:
        raise ValueError(f"{data!r} does not fit in {size} bytes")
    buf[off:off + size] = data.ljust(size, b"\x00")


def build_cmdforha(cmd: bytes) -> bytes:
    buf = bytearray(HDR + len(cmd) + 1)
    _put(buf, 0x00, 0x04, b"root")
    _put(buf, 0x20, 0x24, b"admin")
    _put(buf, 0x44, 0x24, b"admin")
    _put(buf, 0x68, 0x24, b"super_admin")
    buf[0x94:0x98] = MAGIC.to_bytes(4, "little")
    buf[0x98:0x9C] = (len(cmd) + 1).to_bytes(4, "little")
    buf[0x9C:0x9C + len(cmd)] = cmd
    return bytes(buf)


def build_inner_802(cmd: bytes) -> bytes:
    buf = bytearray(0xE1 + len(cmd))
    _put(buf, 0x00, 0x04, b"root")
    _put(buf, 0x20, 0x24, b"FGT_ha_admin")
    _put(buf, 0x44, 0x24, b"FGT_ha_admin")
    _put(buf, 0x68, 0x24, b"super_admin")
    buf[0x94:0x98] = MAGIC.to_bytes(4, "little")
    buf[0x98:0x9C] = (len(cmd) + 1).to_bytes(4, "little")
    buf[0xDE:0xDE + len(cmd)] = cmd
    return bytes(buf)
