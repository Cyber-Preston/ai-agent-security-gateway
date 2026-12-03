from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from app.providers.ollama import generate_response
from app.security.engine import inspect_request
import httpx

app = FastAPI(
    title="AI Agent Security Gateway",
    description="Security gateway for LLMs and AI agents",
    version="0.2.0"
)


class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=8000)


@app.get("/")
def root():
    return {
        "project": "AI Agent Security Gateway",
        "version": "0.2.0",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.post("/v1/inspect")
def inspect(request: ChatRequest):
    return inspect_request(request.prompt)


@app.post("/v1/chat")
async def chat(request: ChatRequest):

    security_result = inspect_request(request.prompt)

    if security_result["decision"] == "block":
        raise HTTPException(
            status_code=403,
            detail={
                "message": "Request blocked by security policy",
                "security": security_result
            }
        )

    try:
        response = await generate_response(request.prompt)

        return {
            "model": "qwen3:4b",
            "security": security_result,
            "response": response
        }

    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="AI provider unavailable"
        )