#!/usr/bin/env python3
"""Replace incompatible SM8950 QNN v85 Taiyi assets with SM8250 GPU segmentation.

Idempotent:
- Backs up /home/kiki/port-rom/work/port/ROM/mi_ext/product/ai/taiyi once to
  /home/kiki/port-rom/work/backups/taiyi-20261128/.
- Stages segment_v3_gpu/3 and segment_model_gpu/1 from device (if not yet staged)
  into /home/kiki/port-rom/work/munch-assets/taiyi-segment-gpu/.
- Removes the 5 SM8950 QNN v85 configs, plugins, and models from mi_ext.
- Packages and installs segment_gpu.json, plugin-segment-segment_v3_gpu-3.taiyi,
  and segment_model_gpu-1.taiyi.model, then verifies zip/hash integrity.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

WORK = Path(__file__).resolve().parents[1]
TAIYI = WORK / "port" / "ROM" / "mi_ext" / "product" / "ai" / "taiyi"
BACKUP = WORK / "backups" / "taiyi-20261128"
STAGE = WORK / "munch-assets" / "taiyi-segment-gpu"

PLUGIN_APK_NAME = "plugin-segment-segment_v3_gpu-3.apk"
PLUGIN_LIBS = (
    "libmace_wrapper.so",
    "libmiaimatting_v3_nova.so",
    "libsegment.so",
    "libvis.so",
)

REMOVE_CONFIGS = (
    "segment_qcom_qnn_8950.json",
    "video_segment_qcom_8950.json",
    "ocr_qcom_qnn_8950.json",
    "qcom_qnn_v2_47_0_v85.json",
    "framework_qnn_v2_47_0.json",
)
REMOVE_PLUGINS = (
    "segment_v3_npu",
    "video_segment_qcom",
    "ocr_qnn_8950",
    "qcom_qnn_v2_47_0_v85",
    "framework_qnn_v2_47_0",
)
REMOVE_MODELS = (
    "segment_model_qcom_qnn_8950",
    "video_segment_model_qcom8950",
    "ocr_model_qnn_minn",
)

SEGMENT_GPU_CONFIG = {
    "parent": "framework_compat",
    "api": "segment",
    "name": "segment_gpu",
    "version": 9,
    "plugin": {
        "id": "segment_v3_gpu",
        "version": 3,
        "required": True,
        "entry": "com.xiaomi.taiyi.plugin.segment.SegmentPlugin",
        "flag": 0,
        "subType": "DEFAULT",
    },
    "models": [
        {
            "id": "segment_model_gpu",
            "version": 1,
            "required": True,
            "flag": 0,
            "subType": "DEFAULT",
        }
    ],
    "disabled": False,
    "type": 0,
    "isLLM": False,
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stage_from_device() -> None:
    plugin_stage = STAGE / "plugin" / "segment_v3_gpu" / "3"
    model_stage = STAGE / "model" / "segment_model_gpu" / "1"
    expected_plugin_files = [
        plugin_stage / PLUGIN_APK_NAME,
        *(plugin_stage / "lib" / "arm64-v8a" / lib for lib in PLUGIN_LIBS),
    ]
    expected_model_file = model_stage / "seg.minn"
    if all(p.is_file() for p in expected_plugin_files) and expected_model_file.is_file():
        print("Using cached staged SM8250 GPU segmentation assets in", STAGE)
        return

    plugin_stage.mkdir(parents=True, exist_ok=True)
    (plugin_stage / "lib" / "arm64-v8a").mkdir(parents=True, exist_ok=True)
    model_stage.mkdir(parents=True, exist_ok=True)

    dev_plugin = "/data/user_de/0/com.xiaomi.aiservice/taiyi/plugin/segment_v3_gpu/3"
    dev_model = "/data/user_de/0/com.xiaomi.aiservice/taiyi/model/segment_model_gpu/1"
    pull_stage = "/data/local/tmp/ki_taiyi_stage"
    subprocess.run(
        [
            "adb",
            "shell",
            f"su -c 'rm -rf {pull_stage} && mkdir -p {pull_stage}/plugin {pull_stage}/model && "
            f"cp -r {dev_plugin}/. {pull_stage}/plugin/ && "
            f"cp -r {dev_model}/. {pull_stage}/model/ && "
            f"chmod -R a+rX {pull_stage}'",
        ],
        check=True,
    )
    try:
        subprocess.run(["adb", "pull", f"{pull_stage}/plugin/.", str(plugin_stage)], check=True)
        subprocess.run(["adb", "pull", f"{pull_stage}/model/.", str(model_stage)], check=True)
    finally:
        subprocess.run(["adb", "shell", f"su -c 'rm -rf {pull_stage}'"], check=False)

    for p in expected_plugin_files:
        assert p.is_file(), f"Missing pulled plugin file: {p}"
    assert expected_model_file.is_file(), f"Missing pulled model file: {expected_model_file}"


def backup_once() -> None:
    if BACKUP.exists():
        print("Backup already exists:", BACKUP)
        return
    BACKUP.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(TAIYI, BACKUP)
    print("Backed up original taiyi directory to", BACKUP)


def remove_incompatible_8950() -> None:
    for cfg in REMOVE_CONFIGS:
        p = TAIYI / "config" / cfg
        if p.exists():
            p.unlink()
            print("Removed config:", p.relative_to(WORK))
    for plug in REMOVE_PLUGINS:
        p = TAIYI / "plugin" / plug
        if p.exists():
            shutil.rmtree(p)
            print("Removed plugin:", p.relative_to(WORK))
    for mdl in REMOVE_MODELS:
        p = TAIYI / "model" / mdl
        if p.exists():
            shutil.rmtree(p)
            print("Removed model:", p.relative_to(WORK))


def write_archives_and_config() -> None:
    plugin_stage = STAGE / "plugin" / "segment_v3_gpu" / "3"
    model_stage = STAGE / "model" / "segment_model_gpu" / "1"

    apk_path = plugin_stage / PLUGIN_APK_NAME
    apk_bytes = apk_path.read_bytes()
    hash_meta = json.dumps(
        [{"name": PLUGIN_APK_NAME, "size": len(apk_bytes), "hash": sha256_bytes(apk_bytes)}],
        indent=2,
    ).encode("utf-8") + b"\n"

    plugin_dir = TAIYI / "plugin" / "segment_v3_gpu" / "3"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    taiyi_zip = plugin_dir / "plugin-segment-segment_v3_gpu-3.taiyi"
    with zipfile.ZipFile(taiyi_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("taiyi_hash.json", hash_meta)
        zf.write(apk_path, PLUGIN_APK_NAME)
        for lib in PLUGIN_LIBS:
            zf.write(plugin_stage / "lib" / "arm64-v8a" / lib, f"lib/arm64-v8a/{lib}")

    model_dir = TAIYI / "model" / "segment_model_gpu" / "1"
    model_dir.mkdir(parents=True, exist_ok=True)
    model_zip = model_dir / "segment_model_gpu-1.taiyi.model"
    with zipfile.ZipFile(model_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.write(model_stage / "seg.minn", "seg.minn")

    cfg_path = TAIYI / "config" / "segment_gpu.json"
    cfg_path.write_text(json.dumps(SEGMENT_GPU_CONFIG, indent=2) + "\n", encoding="utf-8")

    # Verify outputs
    parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert parsed["name"] == "segment_gpu" and parsed["parent"] == "framework_compat" and not parsed["disabled"]

    with zipfile.ZipFile(taiyi_zip, "r") as zf:
        assert zf.testzip() is None, f"Corrupt zip: {taiyi_zip}"
        names = set(zf.namelist())
        assert {"taiyi_hash.json", PLUGIN_APK_NAME, *(f"lib/arm64-v8a/{l}" for l in PLUGIN_LIBS)} <= names
        meta = json.loads(zf.read("taiyi_hash.json").decode("utf-8"))
        apk_data = zf.read(PLUGIN_APK_NAME)
        assert meta[0]["name"] == PLUGIN_APK_NAME
        assert meta[0]["size"] == len(apk_data)
        assert meta[0]["hash"] == sha256_bytes(apk_data)

    with zipfile.ZipFile(model_zip, "r") as zf:
        assert zf.testzip() is None, f"Corrupt zip: {model_zip}"
        assert "seg.minn" in zf.namelist()
        assert zf.getinfo("seg.minn").file_size == (model_stage / "seg.minn").stat().st_size

    print(
        f"Verified segment_gpu.json, {taiyi_zip.name} ({taiyi_zip.stat().st_size} B), "
        f"{model_zip.name} ({model_zip.stat().st_size} B)"
    )


def main() -> int:
    assert TAIYI.is_dir(), f"Missing {TAIYI}"
    backup_once()
    stage_from_device()
    remove_incompatible_8950()
    write_archives_and_config()
    return 0


if __name__ == "__main__":
    sys.exit(main())
