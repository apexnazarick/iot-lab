import asyncio
import aiocoap
import aiocoap.resource as resource
import random
import sys
sys.path.insert(0, '/home/iotlab/iot-lab/logs')
from logger import init_db, log_event

async def main():
    init_db()
    root = resource.Site()
    root.add_resource(['sensors', 'data'], SensorResource())

    ctx = await aiocoap.Context.create_server_context(
        root, bind=('192.168.56.33', 5684))

    ctx.client_credentials.load_from_dict({
        'coaps://192.168.56.33/*': {
            'dtls': {
                'psk': b'SuperSecretKey123',
                'client-identity': b'iotlab'
            }
        }
    })

    print("[SERVER] DTLS CoAP server on 192.168.56.33:5684")
    await asyncio.get_event_loop().create_future()

class SensorResource(resource.Resource):
    async def render_put(self, request):
        payload = request.payload.decode()
        src = str(request.remote.hostinfo)
        print(f"[SERVER] {src} -> {payload}")
        log_event(src_ip=src, dst_ip="192.168.56.33",
                  msg_type="PUT", uri="/sensors/data",
                  payload=payload, size=len(payload), dtls=1)
        return aiocoap.Message(code=aiocoap.CHANGED, payload=b"OK")

    async def render_get(self, request):
        temp = round(random.uniform(20.0, 25.0), 1)
        payload = f"temp={temp}".encode()
        return aiocoap.Message(payload=payload)

if __name__ == "__main__":
    asyncio.run(main())
