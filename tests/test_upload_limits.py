"""Б6: лимиты вложений в POST /messages/send.

По умолчанию 25 МБ на файл, 10 файлов, 50 МБ на сообщение (.env:
UPLOAD_MAX_FILE_MB, UPLOAD_MAX_FILES, UPLOAD_MAX_MESSAGE_MB). Превышение —
413, сообщение не сохраняется. В тестах лимиты маленькие, чтобы не гонять
мегабайты.
"""

import pytest

from api import deps
from core import db
from core.config import MB, UploadLimits


@pytest.fixture
def small_limits(monkeypatch):
    # max_request_bytes = файлы + 1 МБ, так что 10 КБ файлов дают потолок
    # тела чуть больше 1 МБ.
    limits = UploadLimits(max_file_bytes=4 * 1024, max_files=3, max_message_bytes=10 * 1024)
    monkeypatch.setattr(deps.settings, "uploads", limits)
    return limits


def _count_messages() -> int:
    with db.transaction() as conn:
        return conn.execute("SELECT count(*) AS n FROM messages").fetchone()["n"]


def _file(name: str, size: int):
    return ("files", (name, b"x" * size, "application/octet-stream"))


def test_defaults():
    limits = UploadLimits()
    assert (limits.max_file_bytes, limits.max_files, limits.max_message_bytes) == (25 * MB, 10, 50 * MB)


def test_within_limits_delivered(api, corp, small_limits):
    r = api.send(corp["h_emp"], [corp["emp2"]], "ok", files=[_file("a.bin", 4 * 1024), _file("b.bin", 4 * 1024)])
    assert r.status_code == 200, r.text
    assert len(r.json()["attachments"]) == 2


def test_file_too_large(api, corp, small_limits):
    before = _count_messages()
    r = api.send(corp["h_emp"], [corp["emp2"]], "big", files=[_file("big.bin", 4 * 1024 + 1)])
    assert r.status_code == 413
    assert "big.bin" in r.json()["detail"]
    assert _count_messages() == before
    assert api.inbox(corp["h_emp2"]) == []


def test_too_many_files(api, corp, small_limits):
    before = _count_messages()
    r = api.send(corp["h_emp"], [corp["emp2"]], "many", files=[_file(f"{i}.bin", 1) for i in range(4)])
    assert r.status_code == 413
    assert _count_messages() == before


def test_message_total_too_large(api, corp, small_limits):
    """Каждый файл в лимите, а вместе — больше лимита сообщения."""
    before = _count_messages()
    r = api.send(corp["h_emp"], [corp["emp2"]], "sum", files=[_file(f"{i}.bin", 4 * 1024) for i in range(3)])
    assert r.status_code == 413
    assert _count_messages() == before


def test_declared_body_over_ceiling_rejected_before_reading(client, corp, small_limits):
    """Заявленный Content-Length больше потолка — 413 без чтения тела."""
    body = b"x" * (small_limits.max_request_bytes + 1)
    r = client.post(
        "/messages/send", content=body,
        headers={**corp["h_emp"], "content-type": "multipart/form-data; boundary=b"},
    )
    assert r.status_code == 413


def test_chunked_body_over_ceiling_cut_off(client, corp, small_limits):
    """Тело без Content-Length: считается по мере чтения и обрывается."""
    boundary = "bnd"
    head = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"recipient_ids\"\r\n\r\n{corp['emp2']}\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"huge.bin\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    chunk = b"x" * (256 * 1024)
    n_chunks = small_limits.max_request_bytes // len(chunk) + 2

    def stream():
        yield head
        for _ in range(n_chunks):
            yield chunk
        yield tail

    before = _count_messages()
    r = client.post(
        "/messages/send", content=stream(),
        headers={**corp["h_emp"], "content-type": f"multipart/form-data; boundary={boundary}"},
    )
    assert r.status_code == 413
    assert r.json()["detail"] == "Сообщение слишком большое", "оборвал потолок тела, а не маршрут"
    assert _count_messages() == before


def test_other_routes_not_limited(client, corp, small_limits):
    """Потолок тела стоит только на отправке сообщения."""
    r = client.post("/orgs", json={"name": "x" * (small_limits.max_request_bytes // 1000)}, headers=corp["h_ext"])
    assert r.status_code != 413
