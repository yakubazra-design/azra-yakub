"""Deterministic offline provider payloads and HTTP transports for tests."""

import json

import httpx

DUMMY_OPENAI = "test-openai-key"
DUMMY_PARALLEL = "test-parallel-key"

CLAIM_EXTRACTION_PAYLOAD = {
    "hasFactualClaim": True,
    "primaryClaim": "The example organization published a report on 2024-05-01.",
    "verifiablePoints": [
        "The example organization published a report.",
        "The report was published on 2024-05-01.",
    ],
    "excluded": [],
    "searchQueries": ["example organization report 2024-05-01"],
}

ASSESSMENT_PAYLOAD = {
    "assessment": "INSUFFICIENT_EVIDENCE",
    "findings": [
        {
            "type": "caution",
            "text": "The fixture source is synthetic test data and does not establish the claim.",
            "sources": [0],
        }
    ],
    "originalMaterial": {
        "established": False,
        "description": "Synthetic fixture material.",
        "source": 0,
    },
    "why": {
        "supporting": "The fixture contains a synthetic source only.",
        "contradicting": "No fixture source directly contradicts the claim.",
        "sourceQuality": "The fixture uses a documentation-only example domain.",
        "timeline": "The fixture date is provider-reported test data.",
        "uncertain": "No real-world evidence is represented.",
        "choice": "The synthetic fixture is insufficient evidence.",
    },
    "uncertainty": ["No live provider or real-world source was used."],
}

PARALLEL_SEARCH_PAYLOAD = {
    "results": [
        {
            "url": "https://example.com/reports/2024-05-01",
            "title": "Example organization report",
            "publish_date": "2024-05-01",
            "excerpts": [
                "The example organization published a report on 2024-05-01."
            ],
        }
    ],
    "session_id": "phase3-fixture-search",
}

PARALLEL_EXTRACT_PAYLOAD = {
    "results": [
        {
            "url": "https://example.com/reports/2024-05-01",
            "title": "Example organization report",
            "publish_date": "2024-05-01",
            "full_content": (
                "The example organization published a report on 2024-05-01. "
                "This page is synthetic fixture content for offline tests."
            ),
            "excerpts": [],
        }
    ],
    "errors": [],
    "session_id": "phase3-fixture-extract",
}


def openai_chat_response(payload: dict, *, fenced: bool = False) -> httpx.Response:
    content = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    if fenced:
        content = "```json\n" + content + "\n```"
    return httpx.Response(
        200,
        json={"choices": [{"message": {"content": content}}]},
    )


def openai_mock_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/v1/chat/completions":
            raise AssertionError("unexpected OpenAI path")
        if request.headers.get("authorization") != "Bearer " + DUMMY_OPENAI:
            raise AssertionError("unexpected OpenAI credential")
        body = json.loads(request.content)
        prompt = body["messages"][0]["content"]
        if "claim-analysis stage" in prompt:
            payload = CLAIM_EXTRACTION_PAYLOAD
        elif "assessment stage" in prompt:
            payload = ASSESSMENT_PAYLOAD
        else:
            raise AssertionError("unexpected OpenAI prompt")
        return openai_chat_response(payload)

    return httpx.MockTransport(handler)


def parallel_mock_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("x-api-key") != DUMMY_PARALLEL:
            raise AssertionError("unexpected Parallel credential")
        if request.url.path == "/v1/search":
            return httpx.Response(200, json=PARALLEL_SEARCH_PAYLOAD)
        if request.url.path == "/v1/extract":
            return httpx.Response(200, json=PARALLEL_EXTRACT_PAYLOAD)
        raise AssertionError("unexpected Parallel path")

    return httpx.MockTransport(handler)
