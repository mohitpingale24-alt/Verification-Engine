"""Executed inside the approved payments image by the fixed local lab runner."""
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def main(expected):
    app = Path('/payments.py')
    identity = sha256(app.read_bytes()).hexdigest()
    if identity != expected:
        raise ValueError('Image release digest mismatch')
    interfaces = sorted(name for _, name in socket.if_nameindex()
                        if int((Path('/sys/class/net') / name / 'flags').read_text().strip(), 16) & 1)
    root_read_only = bool(os.statvfs('/').f_flag & os.ST_RDONLY)
    restrictions = {'active_interfaces': interfaces, 'root_read_only': root_read_only,
                    'uid': os.getuid(), 'docker_socket_visible': Path('/var/run/docker.sock').exists()}
    if interfaces != ['lo'] or not root_read_only or restrictions['uid'] == 0 or restrictions['docker_socket_visible']:
        raise ValueError('Unexpected isolation configuration')
    with subprocess.Popen([sys.executable,'-I','-B',str(app)],stdout=subprocess.PIPE) as process:
        try:
            address = 'http://127.0.0.1:%d/payments' % int(process.stdout.readline())
            try:
                urlopen(address,timeout=2).close()
                denied = False
            except HTTPError as error:
                denied = error.code == 401
            headers = {'Authorization':'Bearer '+os.environ['PAYMENTS_TOKEN']}
            def read():
                with urlopen(Request(address,headers=headers),timeout=2) as response:
                    return json.load(response)
            before = read()
            transaction = None
            if denied and before == {'version':'2.0','count':2,'cents':4000}:
                with urlopen(Request(address+'/settle-probe',data=b'',headers=headers),timeout=2) as response:
                    created = response.status == 201
                transaction = {'created':created,'after':read()}
            print(json.dumps({'executed_sha256':identity,'unauthenticated_denied':denied,
                              'observed':before,'transaction':transaction,'isolation':restrictions}))
        finally:
            process.terminate()


if __name__ == '__main__':
    main(sys.argv[1])
