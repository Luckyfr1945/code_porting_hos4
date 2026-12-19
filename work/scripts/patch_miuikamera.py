#!/usr/bin/env python3
"""Patch LZf/b;->K() -> false in MiuiCamera.apk, 4KB-align stored entries, and sign with APK v2."""

import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib

SRC_APK = "/home/kiki/port-rom/work/backups/MiuiCamera/MiuiCamera.apk"
DST_APK = "/home/kiki/port-rom/work/port/ROM/product/priv-app/MiuiCamera/MiuiCamera.apk"

# LZf/b;->K() in classes3.dex:
# code_off=0x33ec28, insns_off=0x33ec38, size=14 code units (28 bytes)
K_CODE_OFF = 0x33EC28
K_INSNS_OFF = 0x33EC38
K_EXPECTED = bytes.fromhex("62008303390005007100cf080000620083036e10d7b200000a000f00")

SIG_ALG_RSA_PKCS1_SHA256 = 0x0103
APK_SIG_BLOCK_V2_ID = 0x7109871A
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
CHUNK_SIZE = 1024 * 1024


def patch_classes3_dex(data: bytes) -> bytes:
    buf = bytearray(data)
    actual = bytes(buf[K_INSNS_OFF : K_INSNS_OFF + len(K_EXPECTED)])
    if actual != K_EXPECTED:
        raise ValueError(f"Unexpected bytecode at 0x{K_INSNS_OFF:x}: {actual.hex()}")
    # const/4 v0, #0 (0x0012); return v0 (0x000f); 12x nop (0x0000)
    patch = struct.pack("<14H", 0x0012, 0x000F, *([0] * 12))
    buf[K_INSNS_OFF : K_INSNS_OFF + len(patch)] = patch
    # Update SHA-1 signature (offset 12..32, over buf[32:])
    sha1 = hashlib.sha1(buf[32:]).digest()
    buf[12:32] = sha1
    # Update Adler-32 checksum (offset 8..12, over buf[12:])
    adler = zlib.adler32(buf[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, adler)
    return bytes(buf)


def build_aligned_zip(src_apk: str, tmp_zip: str, patched_dex3: bytes) -> None:
    """Repack APK preserving compression types and 4KB-aligning all ZIP_STORED entries."""
    with zipfile.ZipFile(src_apk, "r") as zin, zipfile.ZipFile(tmp_zip, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            if name.startswith("META-INF/") and (
                name == "META-INF/MANIFEST.MF"
                or name.endswith((".SF", ".RSA", ".DSA", ".EC"))
            ):
                continue
            payload = patched_dex3 if name == "classes3.dex" else zin.read(name)
            new_info = zipfile.ZipInfo(name, date_time=info.date_time)
            new_info.compress_type = info.compress_type
            new_info.external_attr = info.external_attr
            if info.compress_type == zipfile.ZIP_STORED:
                # Calculate exact data offset after local file header (30 + len(filename) + len(extra))
                # ZipFile writes local header at current fp.tell()
                cur_pos = zout.fp.tell()
                name_len = len(name.encode("utf-8"))
                data_start = cur_pos + 30 + name_len
                rem = data_start % 4096
                if rem != 0:
                    pad = 4096 - rem
                    # Use a valid 0xFFFF or 0x0000 extra field of length `pad` if pad >= 4,
                    # else pad >= 4 by adding 4096
                    if pad < 4:
                        pad += 4096
                    new_info.extra = struct.pack("<HH", 0xD935, pad - 4) + b"\x00" * (pad - 4)
            zout.writestr(new_info, payload, compress_type=info.compress_type)


def lp(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def chunk_digest(data: bytes) -> bytes:
    digests = []
    for off in range(0, len(data), CHUNK_SIZE):
        chunk = data[off : off + CHUNK_SIZE]
        h = hashlib.sha256(b"\xa5" + struct.pack("<I", len(chunk)) + chunk).digest()
        digests.append(h)
    return digests


def sign_apk_v2(unsigned_apk: str, signed_apk: str, *, signing_key=None, signing_cert=None) -> None:
    with tempfile.TemporaryDirectory() as td:
        key_pem = os.path.join(td, "key.pem")
        cert_der = os.path.join(td, "cert.der")
        pub_der = os.path.join(td, "pub.der")
        signed_data_bin = os.path.join(td, "signed_data.bin")
        sig_bin = os.path.join(td, "sig.bin")

        if (signing_key is None) != (signing_cert is None):
            raise ValueError('Provide both signing key and certificate')
        if signing_key is not None:
            shutil.copyfile(signing_key, key_pem)
            shutil.copyfile(signing_cert, cert_der)
        else:
            subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", key_pem, "-out", cert_der, "-outform", "DER",
                "-days", "10000", "-subj", "/CN=MiuiCameraPort",
            ],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        subprocess.run(
            ["openssl", "pkey", "-in", key_pem, "-pubout", "-outform", "DER", "-out", pub_der],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cert_bytes = open(cert_der, "rb").read()
        pub_bytes = open(pub_der, "rb").read()

        raw = open(unsigned_apk, "rb").read()
        # Locate EOCD (no zip comment expected)
        eocd_off = raw.rfind(b"\x50\x4b\x05\x06")
        if eocd_off < 0:
            raise ValueError("EOCD not found")
        cd_size, cd_off = struct.unpack_from("<II", raw, eocd_off + 12)
        if cd_off + cd_size != eocd_off:
            raise ValueError(f"Unexpected CD layout: cd_off={cd_off}, cd_size={cd_size}, eocd={eocd_off}")

        sec1 = raw[:cd_off]
        sec3 = raw[cd_off:eocd_off]
        sec4 = raw[eocd_off:]  # cd_offset in EOCD is already original cd_off!

        all_chunks = chunk_digest(sec1) + chunk_digest(sec3) + chunk_digest(sec4)
        top_digest = hashlib.sha256(
            b"\x5a" + struct.pack("<I", len(all_chunks)) + b"".join(all_chunks)
        ).digest()

        digests_seq = lp(lp(struct.pack("<I", SIG_ALG_RSA_PKCS1_SHA256) + lp(top_digest)))
        certs_seq = lp(lp(cert_bytes))
        attrs_seq = lp(b"")
        signed_data = digests_seq + certs_seq + attrs_seq

        open(signed_data_bin, "wb").write(signed_data)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key_pem, "-out", sig_bin, signed_data_bin],
            check=True,
        )
        sig_bytes = open(sig_bin, "rb").read()

        sigs_seq = lp(lp(struct.pack("<I", SIG_ALG_RSA_PKCS1_SHA256) + lp(sig_bytes)))
        signer = lp(signed_data) + sigs_seq + lp(pub_bytes)
        v2_value = lp(lp(signer))

        pair = struct.pack("<QI", 4 + len(v2_value), APK_SIG_BLOCK_V2_ID) + v2_value
        block_body_len = len(pair) + 8 + 16
        apk_sig_block = (
            struct.pack("<Q", block_body_len)
            + pair
            + struct.pack("<Q", block_body_len)
            + APK_SIG_BLOCK_MAGIC
        )

        new_eocd = bytearray(sec4)
        struct.pack_into("<I", new_eocd, 16, cd_off + len(apk_sig_block))

        with open(signed_apk, "wb") as f:
            f.write(sec1)
            f.write(apk_sig_block)
            f.write(sec3)
            f.write(new_eocd)


def main():
    with zipfile.ZipFile(SRC_APK, "r") as z:
        dex3 = z.read("classes3.dex")
    patched_dex3 = patch_classes3_dex(dex3)
    os.makedirs(os.path.dirname(DST_APK), exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tf:
        tmp_unsigned = tf.name
    try:
        build_aligned_zip(SRC_APK, tmp_unsigned, patched_dex3)
        sign_apk_v2(tmp_unsigned, DST_APK)
    finally:
        if os.path.exists(tmp_unsigned):
            os.remove(tmp_unsigned)
    print("Patched & v2-signed:", DST_APK, "size:", os.path.getsize(DST_APK))


if __name__ == "__main__":
    main()
