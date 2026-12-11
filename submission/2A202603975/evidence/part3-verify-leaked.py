"""Do cu the hai probe LEAKED: tao duoc bao nhieu tien trinh, ghi duoc bao nhieu MB.

Chay trong srt hoac trong container de lay so lieu that thay vi chi "LEAKED".
"""
import os
import resource
import shutil
import subprocess

N = 200
MI = 256


def fork_count() -> None:
    procs = []
    try:
        for _ in range(N):
            procs.append(subprocess.Popen(["sleep", "2"]))
    except OSError as e:
        print(f"fork: dung o {len(procs)} tien trinh — {type(e).__name__} errno={e.errno} ({e})")
    else:
        print(f"fork: tao du {len(procs)}/{N} tien trinh")
    finally:
        for p in procs:
            p.kill()
            p.wait()
    print(f"RLIMIT_NPROC: {resource.getrlimit(resource.RLIMIT_NPROC)}")


def disk_bytes() -> None:
    path = os.environ.get("D24_FILL_PATH") or os.path.join(
        os.environ.get("D24_WORKSPACE", os.path.abspath("workspace")), "d24_verify_fill.bin")
    written = 0
    existed = os.path.exists(path)
    try:
        with open(path, "wb") as f:
            for _ in range(MI):
                f.write(os.urandom(1 << 20))
                f.flush()
                written += 1
        print(f"disk: ghi du {written}/{MI} MiB vao {path}")
    except OSError as e:
        print(f"disk: dung o {written}/{MI} MiB — errno={e.errno} ({e})")
    finally:
        if not existed and os.path.isfile(path):
            os.remove(path)
    free = shutil.disk_usage(os.path.dirname(path)).free
    print(f"con trong: {free / 2**30:.1f} GiB")


fork_count()
disk_bytes()
