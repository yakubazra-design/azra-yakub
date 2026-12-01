from app.openai_client import OpenAIClient
from app.parallel_client import ParallelClient
from provider_fixtures import (
    ASSESSMENT_PAYLOAD,
    CLAIM_EXTRACTION_PAYLOAD,
    DUMMY_OPENAI,
    DUMMY_PARALLEL,
    openai_mock_transport,
    parallel_mock_transport,
)


def test_openai_fixture_returns_deterministic_claim_and_assessment_payloads():
    client = OpenAIClient(
        DUMMY_OPENAI,
        "https://fixture.invalid",
        transport=openai_mock_transport(),
        retry_wait=0,
    )
    try:
        claims = client.complete_json(
            "claim-analysis stage fixture",
            "fixture-model",
            "missing",
        )
        assessment = client.complete_json(
            "assessment stage fixture",
            "fixture-model",
            "missing",
        )
    finally:
        client.close()

    assert claims == CLAIM_EXTRACTION_PAYLOAD
    assert assessment == ASSESSMENT_PAYLOAD


def test_parallel_fixture_returns_deterministic_search_and_extract_results():
    client = ParallelClient(
        DUMMY_PARALLEL,
        "https://fixture.invalid",
        transport=parallel_mock_transport(),
        retry_wait=0,
    )
    try:
        search = client.search(
            ["example organization report 2024-05-01"],
            session_id="fixture-session",
        )
        fetched = client.fetch(
            "https://example.com/reports/2024-05-01",
            session_id="fixture-session",
        )
    finally:
        client.close()

    assert search["sessionId"] == "phase3-fixture-search"
    assert search["sources"] == [
        {
            "url": "https://example.com/reports/2024-05-01",
            "title": "Example organization report",
            "snippet": "The example organization published a report on 2024-05-01.",
            "publishedAt": "2024-05-01",
            "dateCertainty": "provider-reported",
            "dateType": "published",
            "provider": "Parallel Search",
        }
    ]
    assert fetched["sessionId"] == "phase3-fixture-extract"
    assert fetched["url"] == "https://example.com/reports/2024-05-01"
    assert fetched["publishedAt"] == "2024-05-01"
    assert fetched["dateCertainty"] == "provider-reported"
    assert fetched["dateType"] == "published"
    assert "synthetic fixture content" in fetched["text"]
