import asyncio
import aiocoap

SERVER = "coaps://192.168.56.33/sensors/data"

async def main(node_id):
    ctx = await aiocoap.Context.create_client_context()

    ctx.client_credentials.load_from_dict({
        'coaps://192.168.56.33/*': {
            'dtls': {
                'psk': b'SuperSecretKey123',
                'client-identity': b'iotlab'
            }
        }
    })

    print(f"[NODE-{node_id}] DTLS client starting...")
    while True:
        payload = f"node={node_id},temp=22.5,humidity=61".encode()
        request = aiocoap.Message(code=aiocoap.PUT, uri=SERVER, payload=payload)
        try:
            response = await ctx.request(request).response
            print(f"[NODE-{node_id}] Response: {response.code}")
        except Exception as e:
            print(f"[NODE-{node_id}] Error: {e}")
        await asyncio.sleep(5)

if __name__ == "__main__":
    import sys
    node_id = sys.argv[1] if len(sys.argv) > 1 else "1"
    asyncio.run(main(node_id))
