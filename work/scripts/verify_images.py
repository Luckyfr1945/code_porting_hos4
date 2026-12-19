from pathlib import Path
import hashlib, json, os, re, shutil, struct, subprocess, sys

root = Path(__file__).resolve().parents[1]
records = {}
# Optional overrides (phone-only variants); defaults are the release paths.
rom = Path(os.environ.get("KI_ROM_DIR", root / "port/ROM"))
out = Path(os.environ.get("KI_OUT_DIR", root / "output"))
cfg = Path(os.environ.get("KI_CFG_DIR", root / "port/build_config"))
reports = Path(os.environ.get("KI_REPORTS_DIR", root / "reports"))
verify = Path(os.environ.get("KI_VERIFY_DIR", root / "verify"))
report_path = reports / "image-roundtrip-verification.json"
if report_path.exists():
    records = json.loads(report_path.read_text())


def is_ext4(img: Path) -> bool:
    with img.open("rb") as f:
        f.seek(1024 + 56)
        return f.read(2) == b"\x53\xef"


def parse_capability_ea(hex_bytes: str) -> int:
    raw = bytes.fromhex("".join(hex_bytes.split()))
    # v2/v3 vfs_cap_data: magic(4) + permitted_lo(4) + inheritable_lo(4) + permitted_hi(4) + inheritable_hi(4)
    lo, hi = struct.unpack_from("<I4xI", raw, 4)
    return lo | (hi << 32)


def verify_ext4(part: str, img: Path, source: Path, dest: Path) -> tuple[int, int]:
    extracted = dest / part
    extracted.mkdir(parents=True, exist_ok=True)
    with (reports / f"verify-{part}.log").open("wb") as log:
        subprocess.run(["/usr/bin/fsck.ext4", "-fn", str(img)], stdout=log, stderr=subprocess.STDOUT, check=True)
        subprocess.run(
            ["/usr/sbin/debugfs", "-R", f"rdump / {extracted}", str(img)],
            stdout=log, stderr=subprocess.STDOUT, check=True,
        )

    count = 0
    links = 0
    rel_paths = []
    for p in sorted(source.rglob("*")):
        rel = p.relative_to(source)
        rel_paths.append(rel.as_posix())
        target = extracted / rel
        if p.is_symlink():
            assert target.is_symlink() and target.readlink() == p.readlink(), str(p)
            links += 1
        elif p.is_file():
            assert target.is_file(), str(p)
            assert hashlib.sha256(p.read_bytes()).digest() == hashlib.sha256(target.read_bytes()).digest(), str(p)
            count += 1
        elif p.is_dir():
            assert target.is_dir(), str(p)

    # Batch stat all entries inside EXT4 to check uid, gid, mode, capabilities, and security.selinux
    expected = {line.split()[0]: line.split()[1:] for line in (cfg / f"{part}_fs_config").read_text().splitlines()}
    ec = {re.sub(r"\\(.)", r"\1", line.split()[0]): line.split()[1] for line in (cfg / f"{part}_file_contexts").read_text().splitlines()}

    all_keys = ["/", part, *[f"{part}/{r}" for r in rel_paths]]
    dbg_cmds = [f'stat "{ "/" if k in ("/", part) else "/" + k[len(part)+1:] }"' for k in all_keys]
    proc = subprocess.run(
        ["/usr/sbin/debugfs", str(img)],
        input=("\n".join(dbg_cmds) + "\n").encode("utf-8"),
        capture_output=True, check=True,
    )
    out_txt = proc.stdout.decode("utf-8", errors="replace")
    blocks = out_txt.split("Inode: ")[1:]
    assert len(blocks) == len(all_keys), f"debugfs stat count mismatch {len(blocks)} != {len(all_keys)}"

    meta_errors = []
    ctx_errors = []
    long_sel_checks = []
    for key, blk in zip(all_keys, blocks):
        if key == "/":
            continue
        m_mode = re.search(r"Mode:\s+0([0-7]+)", blk)
        m_uid = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", blk)
        assert m_mode and m_uid, f"Unparseable stat for {key}: {blk[:120]}"
        uid, gid, mode = m_uid.group(1), m_uid.group(2), m_mode.group(1).zfill(4)
        exp = expected.get(key)
        assert exp is not None, f"Missing fs_config for {key}"
        exp_uid, exp_gid, exp_mode = exp[0], exp[1], exp[2].zfill(4)
        exp_cap = next((int(x.split("=", 1)[1], 16) for x in exp[3:] if x.startswith("capabilities=")), 0)
        if (uid, gid, mode) != (exp_uid, exp_gid, exp_mode):
            meta_errors.append((key, (exp_uid, exp_gid, exp_mode), (uid, gid, mode)))
        m_cap = re.search(r"security\.capability\s+\(\d+\)\s+=\s+([0-9a-fA-F ]+)", blk)
        actual_cap = parse_capability_ea(m_cap.group(1)) if m_cap else 0
        if actual_cap != exp_cap:
            meta_errors.append((key, f"cap={hex(exp_cap)}", f"cap={hex(actual_cap)}"))

        exp_lbl = ec.get("/" + key)
        m_sel = re.search(r'security\.selinux\s+\(\d+\)\s+=\s+"([^"\\]+)', blk)
        if m_sel:
            if m_sel.group(1) != exp_lbl:
                ctx_errors.append((key, exp_lbl, m_sel.group(1)))
        elif re.search(r"security\.selinux\s+\(\d+\)", blk):
            # debugfs stat omits inline '= "..."' when EA value lives in an external ea_inode (>32B)
            long_sel_checks.append((key, exp_lbl))
        else:
            ctx_errors.append((key, exp_lbl, None))

    if long_sel_checks:
        ea_cmds = [f'ea_get "{"/" if k == part else "/" + k[len(part)+1:]}" security.selinux' for k, _ in long_sel_checks]
        ea_proc = subprocess.run(
            ["/usr/sbin/debugfs", str(img)],
            input=("\n".join(ea_cmds) + "\n").encode("utf-8"),
            capture_output=True, check=True,
        )
        ea_lines = [l for l in ea_proc.stdout.decode("utf-8", errors="replace").splitlines() if l.startswith("security.selinux")]
        assert len(ea_lines) == len(long_sel_checks), f"ea_get mismatch {len(ea_lines)} != {len(long_sel_checks)}"
        for (key, exp_lbl), ea_line in zip(long_sel_checks, ea_lines):
            m = re.search(r'=\s+"([^"\\]+)', ea_line)
            actual = m.group(1) if m else None
            if actual != exp_lbl:
                ctx_errors.append((key, exp_lbl, actual))

    assert not meta_errors, f"Metadata mismatches: {meta_errors[:8]}"
    assert not ctx_errors, f"SELinux context mismatches: {ctx_errors[:8]}"
    return count, links


for part in sys.argv[1:] or ["system", "system_ext", "product", "mi_ext", "vendor", "odm"]:
    img = out / f"{part}.img"
    source = rom / part
    dest = verify / part
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    if is_ext4(img):
        count, links = verify_ext4(part, img, source, dest)
    else:
        with (reports / f"verify-{part}.log").open("wb") as log:
            subprocess.run(
                [str(root.parent / "RomTools/tool/bin/extract.erofs"), "-s", "-i", str(img), "-o", str(dest), "-x"],
                stdout=log, stderr=subprocess.STDOUT, check=True,
            )
        extracted = dest / part
        count = 0
        links = 0
        for p in source.rglob("*"):
            target = extracted / p.relative_to(source)
            if p.is_symlink():
                assert target.is_symlink() and target.readlink() == p.readlink(), str(p)
                links += 1
            elif p.is_file():
                assert target.is_file(), str(p)
                assert hashlib.sha256(p.read_bytes()).digest() == hashlib.sha256(target.read_bytes()).digest(), str(p)
                count += 1
            elif p.is_dir():
                assert target.is_dir(), str(p)
        expected = {line.split()[0]: line.split()[1:] for line in (cfg / f"{part}_fs_config").read_text().splitlines()}
        actual = {line.split()[0].rstrip("/"): line.split()[1:] for line in (dest / "config" / f"{part}_fs_config").read_text().splitlines()}
        differences = [(n, a, actual.get(n.rstrip("/"))) for n, a in expected.items() if n != "/" and actual.get(n.rstrip("/")) != a]
        assert not differences, str(differences[:8])
        ec = {re.sub(r"\\(.)", r"\1", line.split()[0]): line.split()[1] for line in (cfg / f"{part}_file_contexts").read_text().splitlines()}
        ac = {re.sub(r"\\(.)", r"\1", line.split()[0]): line.split()[1] for line in (dest / "config" / f"{part}_file_contexts").read_text().splitlines()}
        context_errors = [(p, c, ac.get(p)) for p, c in ec.items() if p != "/" and ac.get(p) != c]
        assert not context_errors, str(context_errors[:8])
    records[part] = {
        "fs_type": "ext4" if is_ext4(img) else "erofs",
        "regular_files_checked": count,
        "symlinks_checked": links,
        "ownership_modes_and_labels_match": True,
        "sha256": hashlib.sha256(img.read_bytes()).hexdigest(),
    }
    print("Verified", records[part]["fs_type"], part, count, "files,", links, "links and metadata", flush=True)
    shutil.rmtree(dest)

(reports / "image-roundtrip-verification.json").write_text(json.dumps(records, indent=2))
