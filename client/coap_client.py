import asyncio
import aiocoap
import hmac
import hashlib

SERVER = "192.168.56.33"
PSK = b'iotlab-secret-key-2026'

def make_token(nonce):
    return hmac.new(PSK, nonce.encode(), hashlib.sha256).hexdigest()

async def main(node_id):
    ctx = await aiocoap.Context.create_client_context()
    print(f"[NODE-{node_id}] Starting with HMAC authentication...")
    seq = 0

    while True:
        try:
            # Step 1 — request challenge nonce from server
            req = aiocoap.Message(code=aiocoap.GET,
                                  uri=f"coap://{SERVER}/auth")
            resp = await ctx.request(req).response
            nonce = resp.payload.decode()
            print(f"[NODE-{node_id}] Got nonce: {nonce[:8]}...")

            # Step 2 — compute HMAC token and send sensor data
            token = make_token(nonce)
            seq += 1
            payload = f"node={node_id},seq={seq},temp=22.5,token={token}".encode()
            req2 = aiocoap.Message(code=aiocoap.PUT,
                                   uri=f"coap://{SERVER}/sensors/data",
                                   payload=payload)
            resp2 = await ctx.request(req2).response
            print(f"[NODE-{node_id}] Response: {resp2.code} | seq={seq}")

        except Exception as e:
            print(f"[NODE-{node_id}] Error: {e}")

        await asyncio.sleep(5)

if __name__ == "__main__":
    import sys
    node_id = sys.argv[1] if len(sys.argv) > 1 else "1"
    asyncio.run(main(node_id))
