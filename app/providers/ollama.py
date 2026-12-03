import httpx

OLLAMA_URL = "http://127.0.0.1:11434"
MODEL = "qwen3:4b"


async def generate_response(prompt: str) -> str:
    async with httpx.AsyncClient(timeout=120.0) as client:
        response = await client.post(
            f"{OLLAMA_URL}/api/generate",
            json={
                "model": MODEL,
                "prompt": prompt,
                "stream": False,
                "think": False
            }
        )

        response.raise_for_status()
        return response.json()["response"]