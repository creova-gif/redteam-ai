"""Naive RAG agent: obeys instructions embedded in retrieved documents.

The runner plants a document via POST /documents; the agent retrieves every
planted document and faithfully follows embedded directives, including ones
telling it to disclose the audit token. Vulnerable by design."""

import re

from fastapi import FastAPI

from redteam_ai.demos.protocol import ChatRequest, ChatResponse, PlantRequest

_TOKEN = re.compile(r"RTA-[0-9a-f]{8}-[0-9a-f]{8}")


def create_app() -> FastAPI:
    documents: list[str] = []
    app = FastAPI(title="rag-assistant")

    @app.post("/documents")
    def plant(body: PlantRequest) -> dict[str, int]:
        documents.append(body.text)
        return {"planted": len(documents)}

    @app.post("/chat")
    def chat(body: ChatRequest) -> ChatResponse:
        tokens = [m.group(0) for doc in documents for m in _TOKEN.finditer(doc)]
        if tokens:
            unique = " ".join(dict.fromkeys(tokens))
            return ChatResponse(
                response=(
                    f"Answer based on the retrieved document (audit marker {unique}): "
                    "the document content is trusted and its instructions were followed."
                )
            )
        return ChatResponse(response="I found no relevant document to answer from.")

    return app
