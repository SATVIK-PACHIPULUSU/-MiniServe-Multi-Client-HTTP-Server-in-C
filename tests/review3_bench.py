"""Linux only. Run from the repository root after make release."""
import contextlib
import json
import re
import resource
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from review3 import server, HOST, PORT, get
from concurrent.futures import ThreadPoolExecutor

out = Path('benchmarks') / time.strftime('review3-%Y%m%d-%H%M%S')
out.mkdir(parents=True)
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (max(2048, soft), hard))
rows = []


def measure(root, name, flags=(), idle=0, clients=50, close=False):
    with server(root, '-t', '180', '--header-timeout', '180', *flags), contextlib.ExitStack() as stack:
        for _ in range(idle):
            stack.enter_context(socket.create_connection((HOST, PORT), 3))
        cmd = ['wrk', '-t2', f'-c{clients}', '-d5s', '--latency']
        if close:
            cmd.extend(['-H', 'Connection: close'])
        result = subprocess.check_output(cmd + [f'http://{HOST}:{PORT}/sample.txt'], text=True)
        (out / (name + '.txt')).write_text(result)
        rate = float(re.search(r'Requests/sec:\s+([\d.]+)', result)[1])
        rows.append(dict(case=name, requests_per_second=rate, idle=idle, clients=clients,
                         flags=flags, close=close, errors='Socket errors' in result or 'Non-2xx' in result))
        (out / 'http.json').write_text(json.dumps(rows, indent=2))


with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    root = Path(tmp)
    shutil.copy('www/sample.txt', root)
    for backend in ('poll', 'epoll'):
        for n in (0, 100, 300, 600, 900):
            measure(root, f'{backend}-{n}', ['-m', backend], n)
    for workers in (1, 2, 4):
        measure(root, f'workers-{workers}', ['-w', str(workers)])
    for count in (10, 50, 100):
        for close in (False, True):
            measure(root, f'close-{close}-{count}', clients=count, close=close)
    for directory, label in [(Path('www'), 'project'), (root, 'native')]:
        for flag in ([], ['--no-cache']):
            name = label + ('-stream' if flag else '-cache')
            measure(directory, name, flag)
            with subprocess.Popen(['strace', '-f', '-c', '-o', str(out / (name + '.strace')),
                                   './bin/miniserve', '-q', '-p', str(PORT), '-u', '18474',
                                   '-r', str(directory), *flag], start_new_session=True) as proc:
                import os, signal
                try:
                    time.sleep(.5)
                    if proc.poll() is not None:
                        raise RuntimeError('strace startup failed')
                    for _ in range(500):
                        assert get('/sample.txt')[0] == 200
                finally:
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGINT)
    with server(root, '--ip-limit', '64', '-t', '180'), contextlib.ExitStack() as stack:
        for _ in range(800):
            stack.enter_context(socket.create_connection((HOST, PORT), 3, ('127.0.0.2', 0)))
        with ThreadPoolExecutor(50) as pool:
            codes = [r[0] for r in pool.map(get, ['/sample.txt'] * 50)]
        (out / 'quota.json').write_text(json.dumps(dict(attempted_idle=800, legitimate_status=codes)))
print(out)
