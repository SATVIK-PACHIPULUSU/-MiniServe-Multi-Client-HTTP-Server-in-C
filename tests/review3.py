from contextlib import contextmanager
import http.client
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

HOST = '127.0.0.1'
PORT = 18473


@contextmanager
def server(root, *options):
    with subprocess.Popen(['./bin/miniserve', '-q', '-p', str(PORT), '-u', '18474',
                           '-r', str(root), *options]) as proc:
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError('server exited')
                try:
                    socket.create_connection((HOST, PORT), 1).close()
                    time.sleep(.05)
                    break
                except OSError:
                    time.sleep(.03)
            else:
                raise TimeoutError('server startup')
            yield
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)


def get(path):
    c = http.client.HTTPConnection(HOST, PORT, timeout=5)
    try:
        c.request('GET', path)
        r = c.getresponse()
        return r.status, r.getheader('Retry-After'), r.read()
    finally:
        c.close()


def check(root):
    data = bytes(range(256)) * 16384
    (root / 'large.txt').write_bytes(data)
    (root / 'small.txt').write_bytes(b'ok')
    for backend in ('poll', 'epoll'):
        for flags in ([], ['--no-cache']):
            with server(root, '-m', backend, *flags):
                c = http.client.HTTPConnection(HOST, PORT, timeout=8)
                c.request('HEAD', '/large.txt')
                r = c.getresponse()
                assert int(r.getheader('Content-Length')) == len(data) and not r.read()
                tag = r.getheader('ETag')
                assert tag
                c.request('GET', '/large.txt')
                time.sleep(.05)
                assert c.getresponse().read() == data
                c.request('GET', '/large.txt', headers={'If-None-Match': tag})
                r = c.getresponse()
                assert r.status == 304 and not r.read()
                c.request('GET', '/small.txt')
                assert c.getresponse().read() == b'ok'
                c.close()
        with server(root, '-m', backend, '--ip-rate', '1'):
            assert get('/small.txt')[0] == 200
            assert get('/small.txt')[:2] == (429, '1')
            time.sleep(1.1)
            assert get('/small.txt')[0] == 200
        with server(root, '-m', backend, '--ip-limit', '1'):
            with socket.create_connection((HOST, PORT), 2):
                assert get('/small.txt')[:2] == (429, '1')
            time.sleep(.1)
            assert get('/small.txt')[0] == 200
        with server(root, '-m', backend), ThreadPoolExecutor(16) as pool:
            replies = list(pool.map(get, ['/api/dns?host=localhost'] * 32))
            assert all(code == 200 and b'localhost' in body for code, _, body in replies)
        print(backend, 'passed')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        check(Path(folder))

