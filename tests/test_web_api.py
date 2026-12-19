"""Integration tests for the local web adapter."""
import pytest
from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)

@pytest.mark.parametrize("algorithm", ["x25519", "rsa_3072"])
def test_round_trip_and_authentication(algorithm):
    key = client.post("/api/keys", json={"algorithm": algorithm}).json()
    assert "private_key" not in key
    token = key["session_id"]
    message = "Hello Bob! مرحبا 🔐"
    encrypted = client.post("/api/encrypt", json={"session_id": token, "plaintext": message, "aad": "context"}).json()
    request = {"session_id": token, "packet": encrypted["packet"], "aad": "context"}
    result = client.post("/api/decrypt", json=request).json()
    assert result["authenticated"] and result["plaintext"] == message
    for modification in ({"tamper": True}, {"aad": "wrong"}):
        result = client.post("/api/decrypt", json={**request, **modification}).json()
        assert not result["authenticated"] and result["plaintext"] is None
    assert client.delete(f"/api/keys/{token}").status_code == 204
    assert client.post("/api/decrypt", json=request).status_code == 404


def test_benchmarks():
    assert client.get("/api/health").json() == {"status": "online"}
    data = client.get("/api/benchmarks").json()
    assert len(data["message_size_results"]) == 4
