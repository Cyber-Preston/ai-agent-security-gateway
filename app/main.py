import time
import httpx

from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from app.providers.ollama import generate_response
from app.security.engine import inspect_request
from app.database.events import init_db, log_event, get_events
from app.security.output_scanner import inspect_output


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="AI Agent Security Gateway",
    description="Security gateway for LLMs and AI agents",
    version="0.4.0",
    lifespan=lifespan
)


class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=8000)


@app.get("/")
def root():
    return {
        "project": "AI Agent Security Gateway",
        "version": "0.4.0",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


def inspect_and_log(prompt, endpoint):

    start = time.perf_counter()

    result = inspect_request(prompt)

    processing_ms = round(
        (time.perf_counter() - start) * 1000,
        3
    )

    event_id = log_event(
        endpoint,
        result,
        processing_ms
    )

    result["event_id"] = event_id
    result["processing_ms"] = processing_ms

    return result


@app.post("/v1/inspect")
def inspect(request: ChatRequest):

    return inspect_and_log(
        request.prompt,
        "/v1/inspect"
    )


@app.post("/v1/chat")
async def chat(request: ChatRequest):

    security_result = inspect_and_log(
        request.prompt,
        "/v1/chat"
    )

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

        start = time.perf_counter()

        output_result = inspect_output(response)

        processing_ms = round(
            (time.perf_counter() - start) * 1000,
            3
        )

        event_id = log_event(
            "/v1/chat/output",
            output_result,
            processing_ms
        )

        safe_metadata = {
            key: value
            for key, value in output_result.items()
            if key != "response"
        }

        safe_metadata["event_id"] = event_id
        safe_metadata["processing_ms"] = processing_ms

        if output_result["decision"] == "block":
            raise HTTPException(
                status_code=403,
                detail={
                    "message": "AI response blocked by output security policy",
                    "security": safe_metadata
                }
            )

        return {
            "model": "qwen3:4b",
            "security": security_result,
            "output_security": safe_metadata,
            "response": output_result["response"]
        }

    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="AI provider unavailable"
        )


@app.get("/v1/events")
def security_events(
    limit: int = Query(default=100, ge=1, le=1000)
):

    events = get_events(limit)

    return {
        "count": len(events),
        "events": events
    }