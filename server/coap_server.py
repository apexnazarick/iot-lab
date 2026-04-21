import asyncio
import aiocoap
import aiocoap.resource as resource
import hmac
import hashlib
import os
import sys
sys.path.insert(0, '/home/iotlab/iot-lab/logs')
from logger import init_db, log_event

PSK = b'iotlab-secret-key-2026'
challenges = {}
seq_tracker = {}

def generate_nonce():
    return os.urandom(16).hex()

def verify_hmac(nonce, token, psk):
    expected = hmac.new(psk, nonce.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, token)

class AuthResource(resource.Resource):
    async def render_get(self, request):
        src = str(request.remote.hostinfo)
        nonce = generate_nonce()
        challenges[src] = nonce
        print(f"[AUTH] Challenge issued to {src}: {nonce[:8]}...")
        return aiocoap.Message(payload=nonce.encode())

class SensorResource(resource.Resource):
    async def render_put(self, request):
        src = str(request.remote.hostinfo)
        payload = request.payload.decode()
        fields = dict(f.split('=') for f in payload.split(',') if '=' in f)
        token = fields.get('token', '')
        seq = int(fields.get('seq', '0'))
        nonce = challenges.get(src, '')

        if not nonce:
            print(f"[AUTH] REJECTED — no challenge for {src}")
            log_event(src_ip=src, dst_ip="server", msg_type="AUTH_FAIL",
                     uri="/sensors/data", payload=payload, size=len(payload))
            return aiocoap.Message(code=aiocoap.UNAUTHORIZED, payload=b"No challenge issued")

        if not verify_hmac(nonce, token, PSK):
            print(f"[AUTH] REJECTED — invalid HMAC from {src}")
            log_event(src_ip=src, dst_ip="server", msg_type="AUTH_FAIL",
                     uri="/sensors/data", payload=payload, size=len(payload))
            return aiocoap.Message(code=aiocoap.UNAUTHORIZED, payload=b"Auth failed")

        last_seq = seq_tracker.get(src, -1)
        if seq <= last_seq:
            print(f"[REPLAY] REJECTED — seq={seq} already seen (last={last_seq}) from {src}")
            log_event(src_ip=src, dst_ip="server", msg_type="REPLAY_DETECTED",
                     uri="/sensors/data", payload=payload, size=len(payload))
            return aiocoap.Message(code=aiocoap.UNAUTHORIZED, payload=b"Replay detected")

        seq_tracker[src] = seq
        del challenges[src]
        print(f"[SERVER] Authenticated {src} — seq={seq} accepted")
        log_event(src_ip=src, dst_ip="server", msg_type="PUT",
                 uri="/sensors/data", payload=payload, size=len(payload))
        return aiocoap.Message(code=aiocoap.CHANGED, payload=b"OK")

async def main():
    init_db()
    root = resource.Site()
    root.add_resource(['auth'], AuthResource())
    root.add_resource(['sensors', 'data'], SensorResource())
    print("[SERVER] CoAP server with HMAC auth + sequence protection on 192.168.56.33:5683")
    await aiocoap.Context.create_server_context(root, bind=('192.168.56.33', 5683))
    await asyncio.get_event_loop().create_future()

if __name__ == "__main__":
    asyncio.run(main())
