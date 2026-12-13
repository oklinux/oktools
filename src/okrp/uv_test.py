import json, socket, sys

def call(obj):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(45)
    s.connect('/etc/okrp/okrp.sock')
    s.sendall((json.dumps(obj) + '\n').encode())
    data = b''
    while not data.endswith(b'\n'):
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    return json.loads(data)

host, port, payload = sys.argv[1], int(sys.argv[2]), sys.argv[3]
r = call({'cmd': 'udp.punch', 'host': host, 'port': port, 'timeout': 30000})
print('PUNCH ' + json.dumps(r), flush=True)
if not r.get('ok'):
    raise SystemExit(1)
r = call({'cmd': 'udp.send', 'host': host, 'port': port, 'data': payload, 'type': 2})
print('SEND ' + json.dumps(r), flush=True)
for _ in range(30):
    r = call({'cmd': 'udp.recv', 'timeout': 1000})
    if r.get('ok') and r.get('type') == 2:
        print('DATA ' + json.dumps(r), flush=True)
        break
else:
    print('DATA timeout', flush=True)
    raise SystemExit(2)
