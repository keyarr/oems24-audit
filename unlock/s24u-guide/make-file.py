#!/usr/bin/env python3
"""make-file.py: the file that goes into toolsfv, made on any computer.

One input, and it must be Samsung's own BYH2 bootloader:

    python3 make-file.py  S928BXXS4BYH2...zip
    python3 make-file.py  BL_S928BXXS4BYH2_..._MULTI_CERT.tar.md5
    python3 make-file.py  abl.elf.lz4
    python3 make-file.py  abl.elf

The output is toolsfv-BYH2.bin, in the folder you run it from.
Nothing else is written, and nothing in your input is changed.

What it does to Samsung's file, and nothing more:

  abl.elf holds, at 0x1000, an outer volume that says it is 0x252000 bytes
  long.  The toolsfv partition is 0x200000 bytes, so the volume as shipped
  cannot lie in it, and the boot code refuses it cut short.  Most of that
  length is empty space behind the packed file.

  So the volume's length, its block count and its header checksum are cut to
  the size the content needs, the empty space is dropped, and the packed file
  gets a fresh name, since Samsung's name for it is already in use by the boot
  code's own main volume.  22 bytes in all, all in the packaging.

  The packed part that holds the programs is untouched, equal to Samsung's by
  its hash.

The result is written only if it is byte for byte the file that ran on the
phone: 741,376 bytes, sha256
39f35bd87824a86d390f4e885d3895a3f2c97e05b4b441b957d58f3556a21361.
Anything else ends in a plain message and no file.

Python 3, standard library only.  Linux and Windows.
"""

import hashlib
import io
import os
import struct
import sys
import uuid
import zipfile
import zlib

# The one bootloader this makes: BYH2, One UI 7 of August 2025.
ABL_SHA = 'b9084659255cd7a3fc5f2fe423fd49984e43ae9c5d87254998f53fc9bbe04428'
ABL_SIZE = 2441528

# Its outer volume, which lies at 0x1000 in abl.elf.
VOL_AT = 0x1000
VOL_LEN = 0x252000
VOL_SHA = '2ed16f5ba2bfb6bfa32688ea00c8fc30171f985161458ce13e02c95e754ab58c'

# The file that ran, and the only one written.
OUT_NAME = 'toolsfv-BYH2.bin'
OUT_SHA = '39f35bd87824a86d390f4e885d3895a3f2c97e05b4b441b957d58f3556a21361'
OUT_SIZE = 741376

BLOCK = 0x200
FRESH = uuid.UUID('5d1c3a52-7e0b-4c0e-9a41-2f6b8d93c417')  # a name nothing in the boot code asks for

LZ4_FRAME_MAGIC = b'\x04\x22\x4d\x18'
LZ4_BLOCK_MAX = {4: 1 << 16, 5: 1 << 18, 6: 1 << 20, 7: 1 << 22}


def die(msg):
    sys.stderr.write(msg.rstrip('\n') + '\n')
    sys.exit(1)


# ------------------------------------------------------- LZ4, frame format and block format

def lz4_block_decode(src, limit=None):
    """One LZ4 block: tokens of literal runs and of offset and length matches."""
    out = bytearray()
    s, n = 0, len(src)
    while s < n and (limit is None or len(out) < limit):
        tok = src[s]
        s += 1
        lit = tok >> 4
        if lit == 15:
            while True:
                if s >= n:
                    raise ValueError('the block ends inside a literal length')
                b = src[s]
                s += 1
                lit += b
                if b != 255:
                    break
        if s + lit > n:
            raise ValueError('the block ends inside its literals')
        out += src[s:s + lit]
        s += lit
        if s >= n:
            break
        if s + 2 > n:
            raise ValueError('the block ends inside an offset')
        off = src[s] | (src[s + 1] << 8)
        s += 2
        m = tok & 15
        if m == 15:
            while True:
                if s >= n:
                    raise ValueError('the block ends inside a match length')
                b = src[s]
                s += 1
                m += b
                if b != 255:
                    break
        m += 4
        if off == 0 or off > len(out):
            raise ValueError('a match points before the start of the block')
        start = len(out) - off
        if start + m <= len(out):
            out += out[start:start + m]
        else:
            for i in range(m):
                out.append(out[start + i])
    return bytes(out)


def lz4_frame_blocks(data, at, block_max):
    """The blocks of an LZ4 frame, whose first block descriptor lies at data[at].

    The bytes, or None if the stream from there is not a frame that ends
    cleanly: a zero sized descriptor, and then nothing or a 4 byte checksum.
    """
    out = bytearray()
    p, n = at, len(data)
    while True:
        if p + 4 > n:
            return None
        size = int.from_bytes(data[p:p + 4], 'little')
        p += 4
        if size == 0:
            return bytes(out) if n - p in (0, 4) else None
        if size > n - p:
            return None
        try:
            out += lz4_block_decode(data[p:p + size], block_max)
        except ValueError:
            return None
        p += size


def lz4_decode(data):
    """Decode an LZ4 frame, or a bare LZ4 block, or None if neither works.

    This frame carries bytes in its header that its own flags do not describe,
    so the blocks do not start where the flags say.  The places a frame could
    begin are tried in turn, and the only one that decodes cleanly is taken.
    """
    if data[:4] != LZ4_FRAME_MAGIC:
        try:
            return lz4_block_decode(data)
        except ValueError:
            return None
    block_max = LZ4_BLOCK_MAX.get((data[5] >> 4) & 0xF)
    if block_max is None:
        die('the lz4 frame names a block size this script does not know')
    at = 6
    if data[4] & 0x04:
        at += 4                                    # a dictionary id
    if data[4] & 0x01:
        at += 8                                    # the size of what is inside
    for start in range(at, at + 24):
        out = lz4_frame_blocks(data, start, block_max)
        if out:
            return out
    return None


# ------------------------------------------------- getting abl.elf out of the download

def tar_member(stream, want, where):
    """One member of a tar, its header block and its data copied as they are."""
    while True:
        head = stream.read(512)
        if len(head) < 512 or head == bytes(512):
            return None
        name = head[:100].split(bytes(1))[0].decode('utf-8', 'replace')
        size = int(head[124:136].split(bytes(1))[0].strip() or b'0', 8)
        data = stream.read((size + 511) // 512 * 512)
        if name == want:
            return data[:size]


def abl_from_tar(stream, where):
    data = tar_member(stream, 'abl.elf.lz4', where)
    if data is None:
        die('%s holds no member abl.elf.lz4' % where)
    return data


def abl_from_input(path):
    """abl.elf, out of whatever Samsung's download was."""
    with open(path, 'rb') as f:
        head = f.read(4)
    if head == b'PK\x03\x04':
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            bl = [n for n in names
                  if n.lower().endswith(('.tar.md5', '.tar'))
                  and os.path.basename(n).upper().startswith('BL_')]
            bl = bl or [n for n in names if n.lower().endswith(('.tar.md5', '.tar'))]
            if not bl:
                die('%s holds no BL package' % path)
            if len(bl) > 1:
                die('%s holds more than one BL package: %s' % (path, ', '.join(sorted(bl))))
            with z.open(bl[0]) as inner:
                return abl_from_tar(inner, bl[0])
    with open(path, 'rb') as f:
        data = f.read()
    if data[:4] == b'\x7fELF':
        return data
    if data[257:262] == b'ustar' and data[:100].split(bytes(1))[0]:
        return abl_from_tar(io.BytesIO(data), path)
    out = lz4_decode(data)
    if out is None:
        die('%s is not an ELF file, an lz4 file, a tar or a zip' % path)
    return out


def load_abl(path):
    if not os.path.isfile(path):
        die('no such file: %s' % path)
    abl = abl_from_input(path)
    if abl[:4] != b'\x7fELF':
        abl = lz4_decode(abl)
        if abl is None:
            die('that is not an lz4 file, so it holds no abl.elf')
    if len(abl) != ABL_SIZE or hashlib.sha256(abl).hexdigest() != ABL_SHA:
        die('that is not the abl.elf this makes.\n'
            'It must be Samsung\'s own BYH2, One UI 7 of August 2025: %d bytes, sha256 %s.\n'
            'Got %d bytes, sha256 %s.'
            % (ABL_SIZE, ABL_SHA, len(abl), hashlib.sha256(abl).hexdigest()))
    return abl


# ------------------------------------------------------------------- the two changes

def words(head):
    return sum(struct.unpack('<%dH' % (len(head) // 2), head)) & 0xffff


def file_sum(head):
    h = bytearray(head)
    h[16] = h[17] = h[23] = 0
    return -sum(h) & 0xff


def make_file(vol):
    """The volume cut to the length its content needs, the packed file under a fresh name."""
    length, sig = struct.unpack_from('<QI', vol, 0x20)
    hlen, = struct.unpack_from('<H', vol, 0x30)
    blocks, block = struct.unpack_from('<II', vol, 0x38)
    if sig != 0x4856465f or hlen != 0x48 or block != BLOCK or blocks * block != length or words(vol[:hlen]):
        die('the volume is not the shape of Samsung\'s outer volume')
    size = int.from_bytes(vol[hlen + 20:hlen + 23], 'little')
    end = hlen + size
    if vol[hlen + 16] != file_sum(vol[hlen:hlen + 24]) or any(x != 0xff for x in vol[end:length]):
        die('the volume\'s file header, or its empty space, is not as expected')
    new = -(-end // BLOCK) * BLOCK
    if new % BLOCK or new < end:
        die('the length 0x%x does not hold the file, which ends at 0x%x' % (new, end))

    out = bytearray(vol[:end] + bytes([0xff]) * (new - end))
    struct.pack_into('<Q', out, 0x20, new)
    struct.pack_into('<I', out, 0x38, new // BLOCK)
    out[hlen:hlen + 16] = FRESH.bytes_le
    out[hlen + 16] = file_sum(out[hlen:hlen + 24])
    struct.pack_into('<H', out, 0x32, 0)
    struct.pack_into('<H', out, 0x32, -words(out[:hlen]) & 0xffff)
    return bytes(out), vol, end


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__.strip() + '\n')
    abl = load_abl(argv[1])
    vol = abl[VOL_AT:VOL_AT + VOL_LEN]
    if hashlib.sha256(vol).hexdigest() != VOL_SHA:
        die('the volume at 0x%x is not BYH2\'s: sha256 %s' % (VOL_AT, hashlib.sha256(vol).hexdigest()))

    out, src, end = make_file(vol)
    got = hashlib.sha256(out).hexdigest()
    if len(out) != OUT_SIZE or got != OUT_SHA:
        die('the result is not the file that ran.\n'
            'It must be %d bytes, sha256 %s.\n'
            'Got %d bytes, sha256 %s.  Nothing was written.'
            % (OUT_SIZE, OUT_SHA, len(out), got))

    diff = [i for i in range(len(out)) if out[i] != src[i]]
    packed = out[0x48 + 24:end] == src[0x48 + 24:end]
    with open(OUT_NAME, 'wb') as f:
        f.write(out)
    print('%s: %d bytes' % (OUT_NAME, len(out)))
    print('  sha256 %s' % got)
    print('  bytes that differ from Samsung\'s volume: %d, at %s' % (len(diff), ' '.join(hex(i) for i in diff)))
    print('  the packed part that holds the programs: %s'
          % ('Samsung\'s, byte for byte' if packed else 'CHANGED, which is not what ran'))
    print('  copy it to the phone, then run phone.sh look')


if __name__ == '__main__':
    try:
        main(sys.argv)
    except (OSError, EOFError, ValueError, IndexError, NotImplementedError,
            RuntimeError, zipfile.BadZipFile, zlib.error) as e:
        # A download that is cut off or damaged ends here, in words.
        die('stopped: %s: %s\n'
            'Most likely the download is cut off or damaged: download it again,\n'
            'and use no file from this run.' % (type(e).__name__, e))
