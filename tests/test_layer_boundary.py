"""Граница слоёв: транспорт ↔ проверяющий (mimir_layer_separation_v1.md).

1. Транспортные модули не импортируют DLP, модерацию, изоляцию,
   организации и ИИ.
2. Транспорт работает без проверяющего (Продукт 3): доставляет всегда,
   DLP-данных не пишет.
3. Транспорт выполняет ответ ЛЮБОГО проверяющего, не только DLP.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from api.deps import get_delivery_gate
from api.server import app
from core import db
from core.delivery_gate import GateAction, GateDecision, GateReceipt

ROOT = Path(__file__).resolve().parent.parent

TRANSPORT_MODULES = [
    "core/messages_store.py",
    "core/delivery_gate.py",
    "api/routes/messages.py",
]

# Модули других слоёв — транспорт не должен знать о них.
FORBIDDEN_MODULES = (
    "core.dlp_", "core.message_bridge", "core.message_parser",
    "core.moderation", "core.isolation", "core.org_store",
    "core.watchlist_store", "core.access_store",
    "core.mimir", "core.router", "core.memory", "models",
)
# То же через общий api/deps.py: экземпляры сторов других слоёв.
FORBIDDEN_DEPS_NAMES = {
    "dlp_events_store", "moderation_store", "moderation_decisions_store",
    "isolation_store", "isolation_decisions_store", "org_store",
    "watchlist_store", "access_store", "contacts_store", "mimir",
    "require_hold_decision_access", "require_not_isolated", "require_officer_for_user",
    "require_security_officer", "officer_org_ids", "offboarding",
}


def _imports(path: Path) -> tuple[set[str], set[str]]:
    """(импортированные модули, имена, взятые из api.deps)."""
    modules, deps_names = set(), set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
            modules.update(f"{node.module}.{alias.name}" for alias in node.names)
            if node.module == "api.deps":
                deps_names.update(alias.name for alias in node.names)
    return modules, deps_names


@pytest.mark.parametrize("module", TRANSPORT_MODULES)
def test_transport_does_not_import_other_layers(module):
    modules, deps_names = _imports(ROOT / module)
    bad = sorted(m for m in modules if m.startswith(FORBIDDEN_MODULES))
    assert not bad, f"{module} импортирует модули других слоёв: {bad}"
    bad_deps = sorted(deps_names & FORBIDDEN_DEPS_NAMES)
    assert not bad_deps, f"{module} берёт из api.deps сторы других слоёв: {bad_deps}"


@pytest.fixture
def gate_override():
    def _set(gate):
        app.dependency_overrides[get_delivery_gate] = lambda: gate
    yield _set
    app.dependency_overrides.pop(get_delivery_gate, None)


def _count(table: str) -> int:
    with db.transaction() as conn:
        return conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"]


def test_without_gate_everything_is_delivered(api, client, corp, gate_override):
    """Продукт 3: тот же сотрудник и тот же текст, что с DLP уходят на
    удержание (test_reading), без проверяющего доставляются; входящий
    фишинг никого не изолирует; DLP-данные не пишутся."""
    gate_override(None)

    r = api.send(corp["h_emp"], [corp["ext"]], "база",
                 files=[("files", ("clients.docx", b"PK..", "x"))])
    assert r.status_code == 200 and "hold_id" not in r.json(), r.text
    assert [m["text"] for m in api.inbox(corp["h_ext"])] == ["база"]

    r = api.send(corp["h_ext"], [corp["emp"]], "срочно http://evil.example/login")
    assert r.status_code == 200 and "hold_id" not in r.json(), r.text

    assert _count("dlp_event_records") == 0
    assert _count("moderation_holds") == 0
    assert _count("isolation_records") == 0


def test_same_messages_with_dlp_gate(api, corp):
    """Контроль к предыдущему тесту: с DLP те же сообщения удерживаются и
    изолируют — значит, разница именно в проверяющем."""
    r = api.send(corp["h_emp"], [corp["ext"]], "база",
                 files=[("files", ("clients.docx", b"PK..", "x"))])
    assert r.json()["status"] == "pending_moderation"
    api.send(corp["h_ext"], [corp["emp"]], "срочно http://evil.example/login")
    assert _count("moderation_holds") == 1
    assert _count("isolation_records") == 1
    assert _count("dlp_event_records") > 0


class _FakeGate:
    """Проверяющий, который ничего не знает про DLP: отвечает заданным
    решением и запоминает, что транспорт вызвал."""

    def __init__(self, action, **kw):
        self.decision = GateDecision(action, gate_state="квитанция", **kw)
        self.recorded = []

    def inspect(self, message):
        return self.decision

    def record(self, message, decision):
        self.recorded.append((message.message_id, decision.gate_state))
        return GateReceipt(hold_id="h-1" if decision.action == GateAction.HOLD else None)


def test_transport_executes_any_gate_hold(api, client, gate_override):
    a, h_a = api.register("a@x.org")
    b, h_b = api.register("b@x.org")
    gate = _FakeGate(GateAction.HOLD, reasons=["просто так"])
    gate_override(gate)

    r = api.send(h_a, [b], "привет")
    assert r.status_code == 200
    assert r.json() == {"status": "pending_moderation", "hold_id": "h-1",
                        "threat_reasons": ["просто так"]}
    assert api.inbox(h_b) == [], "удержанное не видно получателю"
    assert len(gate.recorded) == 1 and gate.recorded[0][1] == "квитанция", \
        "транспорт вернул квитанцию проверяющему нетронутой"


def test_transport_executes_any_gate_refuse(api, gate_override):
    a, h_a = api.register("a@x.org")
    b, _ = api.register("b@x.org")
    gate = _FakeGate(GateAction.REFUSE, refusal_status=418, refusal_detail="нет")
    gate_override(gate)

    r = api.send(h_a, [b], "привет")
    assert r.status_code == 418 and r.json()["detail"] == "нет"
    assert _count("messages") == 0
    assert gate.recorded == [], "при отказе record() не вызывается"
