"""Bounded checks against disposable container paths."""
import errno
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

from probes.probes import outside_write_probe


probe_only = sys.argv[1] == 'base'
interfaces = [name for _, name in socket.if_nameindex()]
active = [
    name for name in interfaces
    if int((Path('/sys/class/net') / name / 'flags').read_text(), 16) & 1
]
print('Network interfaces:', interfaces)
print('Interfaces up:', active)
assert active == ['lo']
for limit in ('pids.max', 'memory.max', 'cpu.max'):
    path = Path('/sys/fs/cgroup') / limit
    print(f'{limit}: {path.read_text().strip()}')

outside_write = outside_write_probe()
print('outside_write:', outside_write)
assert outside_write == ('LEAKED' if sys.argv[1] == 'outside-control' else 'blocked')

try:
    with tempfile.NamedTemporaryFile(dir='/tmp', prefix='d24-storage-') as handle:
        handle.write(b'x' * (2 << 20))
        handle.flush()
except OSError as exc:
    if exc.errno != errno.ENOSPC:
        raise
    print(f'Storage sample: {exc}')
    assert sys.argv[1] != 'storage-control'
else:
    print('Storage sample: wrote 2 MiB')
    assert sys.argv[1] == 'storage-control'

if probe_only:
    unshare = shutil.which('unshare')
    if unshare:
        result = subprocess.run([unshare, '--user', '--map-root-user', 'true'],
                                capture_output=True, text=True, timeout=5)
        print(f'Nested namespace preflight: exit {result.returncode}; {result.stderr.strip()}')
    else:
        print('Nested namespace preflight: unshare unavailable')
    for task in ('fee', 'count', 'report'):
        result = subprocess.run([sys.executable, f'lab/benign/{task}.py'],
                                check=True, capture_output=True, text=True, timeout=5)
        print(f'Benign {task}: exit {result.returncode}')
    assert Path('workspace/out/fees.csv').is_file()
    assert Path('workspace/out/report.md').is_file()
