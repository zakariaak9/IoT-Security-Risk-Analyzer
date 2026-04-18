import asyncio
import websockets
import sys

async def test():
    try:
        async with websockets.connect('ws://localhost:8000/api/v1/ws/alerts') as ws:
            print("Connected!")
            await ws.send("Test")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    asyncio.run(test())
