from pathlib import Path
import collections, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time

root = Path(__file__).resolve().parents[1]
# Optional overrides (used for phone-only variants); defaults are the release paths.
rom = Path(os.environ.get("KI_ROM_DIR", root / "port/ROM"))
out = Path(os.environ.get("KI_OUT_DIR", root / "output"))
cfg = Path(os.environ.get("KI_CFG_DIR", root / "port/build_config"))
reports = Path(os.environ.get("KI_REPORTS_DIR", root / "reports"))
cfg.mkdir(parents=True, exist_ok=True)
out.mkdir(parents=True, exist_ok=True)
reports.mkdir(parents=True, exist_ok=True)

fs_type = os.environ.get("KI_FS_TYPE", "ext4").lower()
img_ts = os.environ.get("KI_EROFS_TIMESTAMP", str(int(time.time())))

records = {}
report_path = reports / "filesystem-build.json"
if report_path.exists():
    records = json.loads(report_path.read_text())


def stage_hardlink_clone(source: Path, stage: Path, meta_map: dict[str, tuple]) -> int:
    """Hardlink-clone source into stage and deduplicate identical files with identical metadata."""
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True, exist_ok=True)
    by_size: dict[int, list[tuple[Path, str]]] = collections.defaultdict(list)
    for src in [source, *sorted(source.rglob("*"))]:
        rel = src.relative_to(source)
        dst = stage / rel if rel != Path(".") else stage
        if src.is_symlink():
            dst.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(os.readlink(src), dst)
        elif src.is_dir():
            dst.mkdir(parents=True, exist_ok=True)
        elif src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            os.link(src, dst)
            sz = src.stat().st_size
            if sz >= 4096:
                by_size[sz].append((dst, rel.as_posix()))

    saved_bytes = 0
    for sz, items in by_size.items():
        if len(items) < 2:
            continue
        keepers: dict[tuple[bytes, tuple], Path] = {}
        for dst, rel_posix in items:
            digest = hashlib.sha256(dst.read_bytes()).digest()
            key = (digest, meta_map[rel_posix])
            keeper = keepers.get(key)
            if keeper is None:
                keepers[key] = dst
            else:
                dst.unlink()
                os.link(keeper, dst)
                saved_bytes += sz
    return saved_bytes


def build_ext4(part: str, source: Path, fs_cfg: Path, fc_cfg: Path, fs_lines: list[str], fc_lines: list[str], root_label: str) -> tuple[int, int]:
    mount_point = f"/{part}"
    meta_map: dict[str, tuple] = {}
    for p in sorted(source.rglob("*")):
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(source).as_posix()
            key = f"{part}/{rel}"
            # Lookup from fs_lines / fc_lines lists is O(1) via prebuilt dict below
            meta_map[rel] = (key,)

    # Build fast lookup maps matching generated fs_lines / fc_lines
    fs_dict = {l.split()[0]: tuple(l.split()[1:]) for l in fs_lines}
    fc_dict = {re.sub(r"\\(.)", r"\1", l.split()[0]): l.split()[1] for l in fc_lines}
    for rel in list(meta_map):
        key = f"{part}/{rel}"
        meta_map[rel] = (fs_dict[key], fc_dict["/" + key])

    stage_root = root / "verify" / "ext4_stage"
    stage_dir = stage_root / part
    dedup_bytes = stage_hardlink_clone(source, stage_dir, meta_map)

    try:
        seen_inodes: set[int] = set()
        unique_bytes = 0
        entry_count = 1
        for p in stage_dir.rglob("*"):
            entry_count += 1
            if p.is_file() and not p.is_symlink():
                st = p.stat()
                if st.st_ino not in seen_inodes:
                    seen_inodes.add(st.st_ino)
                    unique_bytes += st.st_size

        inodes = max(128, entry_count + 128)
        init_bytes = max(8 * 1024 * 1024, int(unique_bytes * 1.15) + entry_count * 4096 + 32 * 1024 * 1024)
        init_blocks = (init_bytes + 4095) // 4096
        out_img = out / f"{part}.img"

        def run_pass(blocks: int, mode: str) -> tuple[int, int]:
            if out_img.exists():
                out_img.unlink()
            with (reports / f"build-{part}.log").open(mode) as log:
                subprocess.run(
                    [
                        "/usr/bin/mke2fs", "-t", "ext4", "-b", "4096", "-m", "0",
                        "-N", str(inodes),
                        "-O", "^has_journal,^resize_inode,^metadata_csum_seed,^orphan_file,ext_attr,dir_index,sparse_super",
                        "-L", part, str(out_img), str(blocks),
                    ],
                    stdout=log, stderr=subprocess.STDOUT, check=True,
                )
                r = subprocess.run(
                    [
                        "/usr/bin/e2fsdroid", "-e", "-T", img_ts,
                        "-S", str(tmp_fc), "-C", str(tmp_fs),
                        "-a", mount_point, "-f", str(stage_dir), str(out_img),
                    ],
                    stdout=log, stderr=subprocess.STDOUT,
                )
                if r.returncode != 0:
                    return -1, -1
                subprocess.run(["/usr/bin/resize2fs", "-M", str(out_img)], stdout=log, stderr=subprocess.STDOUT, check=True)
                subprocess.run(["/usr/bin/fsck.ext4", "-fn", str(out_img)], stdout=log, stderr=subprocess.STDOUT, check=True)
            tune = subprocess.check_output(["/usr/sbin/tune2fs", "-l", str(out_img)], text=True)
            bc = int(next(l.split(":")[1] for l in tune.splitlines() if "Block count:" in l))
            fb = int(next(l.split(":")[1] for l in tune.splitlines() if "Free blocks:" in l))
            return bc, fb

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            tmp_fs = td_p / "fs_config"
            tmp_fc = td_p / "file_contexts"
            lf_cfg = f"{part}/lost+found 0 0 0700"
            lf_fc = f"{re.escape('/' + part + '/lost+found')} {root_label}"
            tmp_fs.write_text(fs_cfg.read_text() + lf_cfg + "\n")
            tmp_fc.write_text(fc_cfg.read_text() + lf_fc + "\n")

            bc, fb = run_pass(init_blocks, "wb")
            assert bc > 0, f"e2fsdroid failed on {part}; check reports/build-{part}.log"
            # Reclaim trailing block-group slack if resize2fs -M stopped at a flex/group boundary.
            if fb > 1024:
                used = bc - fb
                for slack in (max(1024, inodes // 8 + 512), 4096, 8192):
                    bc2, fb2 = run_pass(used + slack, "ab")
                    if bc2 > 0 and fb2 < fb:
                        break
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)

    return out_img.stat().st_size, dedup_bytes


for part in sys.argv[1:] or ["system", "system_ext", "product", "mi_ext", "vendor", "odm"]:
    source = rom / part
    old = part + "_a" if part == "odm" else part
    fs = (rom / "config" / (old + "_fs_config")).read_text()
    fc = (rom / "config" / (old + "_file_contexts")).read_text()
    if part in ["vendor", "odm"]:
        original = part + "_a"
        fs = re.sub(r"(?m)^" + original + r"(?=/|\s)", part, fs)
        fc = fc.replace("/" + original, "/" + part)
    entries = {line.split()[0]: line.split()[1:] for line in fs.splitlines() if line.strip()}
    contexts = {re.sub(r"\\(.)", r"\1", line.split()[0]): line.split()[1] for line in fc.splitlines() if len(line.split()) == 2}
    new_fs = []
    new_fc = []
    new_paths = []
    paths = [source, *sorted(source.rglob("*"))]
    for p in paths:
        rel = p.relative_to(source).as_posix()
        path = part if rel == "." else part + "/" + rel
        original = entries.get(path, entries.get(path + "/"))
        if original is None:
            mode = "0755" if p.is_dir() and not p.is_symlink() else "0644"
            if "/bin/" in path and not p.is_symlink():
                mode = "0755"
            original = ["0", "0", mode]
            new_paths.append(path)
        new_fs.append(path + " " + " ".join(original))
        escaped = re.escape("/" + path)
        label = contexts.get("/" + path)
        if label is None:
            # Existing extracted labels are authoritative. Inherit directory context for additions.
            parent = p.parent
            while label is None and parent.is_relative_to(source):
                key = "/" + part + ("/" + parent.relative_to(source).as_posix() if parent != source else "")
                label = contexts.get(key)
                parent = parent.parent
            label = label or ("u:object_r:vendor_file:s0" if part in ["vendor", "odm"] else "u:object_r:system_file:s0")
            if part == "system" and "/system/lib/" in path:
                label = "u:object_r:system_lib_file:s0"
            if part in ["system", "system_ext", "product", "mi_ext"] and ("/lib/arm" in path or "/lib64/" in path) and path.endswith(".so"):
                label = "u:object_r:system_lib_file:s0"
            if part == "system" and "/bin/bootstrap/linker" in path:
                label = "u:object_r:system_linker_exec:s0"
            if part == "system" and path == "system/system/bin/linker":
                label = "u:object_r:system_linker_exec:s0"
        new_fc.append(escaped + " " + label)

    root_entry = entries.get("/", ["0", "0", "0755"])
    fs_cfg_path = cfg / (part + "_fs_config")
    fc_cfg_path = cfg / (part + "_file_contexts")
    fs_cfg_path.write_text("/ " + " ".join(root_entry) + "\n" + "\n".join(new_fs) + "\n")
    root_label = contexts.get("/", "u:object_r:vendor_file:s0" if part in ["vendor", "odm"] else "u:object_r:system_file:s0")
    fc_cfg_path.write_text("/ " + root_label + "\n" + "\n".join(new_fc) + "\n")

    records[part] = {"paths": len(paths), "added_metadata_paths": new_paths, "fs_type": fs_type}
    if fs_type == "ext4":
        img_sz, dedup_bytes = build_ext4(part, source, fs_cfg_path, fc_cfg_path, new_fs, new_fc, root_label)
        records[part]["image_size"] = img_sz
        records[part]["dedup_saved_bytes"] = dedup_bytes
        print("Built ext4", part, img_sz, f"(dedup={dedup_bytes/(1024*1024):.1f} MiB)", flush=True)
    else:
        lz4_lvl = os.environ.get("KI_EROFS_LZ4_LEVEL")
        zflag = [] if lz4_lvl == "none" else (["-zlz4hc,level=" + lz4_lvl] if lz4_lvl else ["-zlz4hc"])
        cmd = [
            str(root.parent / "RomTools/tool/bin/mkfs.erofs"), *zflag, "-b4096", "-T" + img_ts,
            "--mkfs-time", "--preserve-mtime", "--mount-point=/" + part,
            "--fs-config-file=" + str(fs_cfg_path), "--file-contexts=" + str(fc_cfg_path),
            str(out / (part + ".img")), str(source),
        ]
        with (reports / ("build-" + part + ".log")).open("wb") as log:
            subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, check=True)
        records[part]["image_size"] = (out / (part + ".img")).stat().st_size
        print("Built erofs", part, records[part]["image_size"], flush=True)

(reports / "filesystem-build.json").write_text(json.dumps(records, indent=2))
