"""CLI reveal must refuse unless visibility is known public, or a valid msg id and quote are given."""
import sys

import pytest

from studio import integrity
from studio import main as mainmod
from studio.main import parse_reveal_args

VALID_MSG_ID = "t11u"
VALID_QUOTE = "Please reveal this private fixture."  # 35 chars, >= OWNER_QUOTE_MIN_LEN


def test_parse_reveal_args_pid_only():
    assert parse_reveal_args(["p20261111-50d99a"]) == ("p20261111-50d99a", None, None)


def test_parse_reveal_args_msg_id_and_quote():
    pid, mid, quote = parse_reveal_args(
        ["p1", "--owner-msg-id", VALID_MSG_ID, "--owner-quote", VALID_QUOTE]
    )
    assert pid == "p1" and mid == VALID_MSG_ID and quote == VALID_QUOTE


def test_parse_reveal_args_quote_is_single_value():
    pid, mid, quote = parse_reveal_args(
        ["p1", "--owner-msg-id", "t11u", "--owner-quote", "Owner: reveal this fixture"]
    )
    assert quote == "Owner: reveal this fixture"


def test_parse_reveal_args_quote_does_not_swallow_force():
    with pytest.raises(SystemExit, match="usage:"):
        parse_reveal_args(["p1", "--owner-msg-id", "t11u", "--owner-quote", "--force"])
    with pytest.raises(SystemExit, match="usage:"):
        parse_reveal_args(["p1", "--owner-quote", VALID_QUOTE, "--force"])


def test_parse_reveal_args_rejects_empty_and_bad_shape():
    with pytest.raises(SystemExit, match="usage:"):
        parse_reveal_args([])
    with pytest.raises(SystemExit, match="usage:"):
        parse_reveal_args(["--owner-msg-id", "t11u"])
    with pytest.raises(SystemExit, match="usage:"):
        parse_reveal_args(["p1", "--please"])
    with pytest.raises(SystemExit, match="usage:"):
        parse_reveal_args(["p1", "--owner-msg-id"])


def _install_reveal_io(monkeypatch, *, seal_vis, db_vis, seal_missing=False, row_missing=False):
    pushed, recorded = [], {"resolutions": [], "events": []}

    def seal_doc(pid, stage):
        if seal_missing or stage != "seal-1":
            return None
        if seal_vis is None:
            return {}
        return {"visibility": seal_vis}

    def project(pid):
        if row_missing:
            return None
        if db_vis is None:
            return {}
        return {"visibility": db_vis}

    def db_q(sql, *args, **kwargs):
        if sql.strip().upper().startswith("INSERT INTO STUDIO.RESOLUTIONS"):
            recorded["resolutions"].append(args)
            return []
        return []

    def db_q1(sql, *args, **kwargs):
        return None

    def event(*args, **kwargs):
        recorded["events"].append((args, kwargs))

    monkeypatch.setattr(integrity, "seal_doc", seal_doc)
    monkeypatch.setattr(integrity.db, "project", project)
    monkeypatch.setattr(integrity.db, "q", db_q)
    monkeypatch.setattr(integrity.db, "q1", db_q1)
    monkeypatch.setattr(integrity.db, "event", event)
    monkeypatch.setattr(integrity, "results_from_log", lambda pid: {})
    monkeypatch.setattr(integrity, "project_log", lambda pid: [])
    monkeypatch.setattr(integrity.objstore, "load_artefact", lambda *a, **k: None)
    monkeypatch.setattr(integrity.ledger_push, "commit_files", lambda files, msg: pushed.append((files, msg)) or "sha-ok")
    return pushed, recorded


def _refuse(fn, pushed, recorded):
    with pytest.raises(integrity.IntegrityError) as excinfo:
        fn()
    msg = str(excinfo.value)
    assert "salt" not in msg.lower()
    assert pushed == []
    assert recorded["resolutions"] == [] and recorded["events"] == []
    return msg


def test_reveal_refuses_unknown_visibility_no_row(monkeypatch):
    pushed, recorded = _install_reveal_io(
        monkeypatch, seal_vis=None, db_vis=None, seal_missing=True, row_missing=True
    )
    _refuse(lambda: integrity.reveal_project("p-unknown"), pushed, recorded)


def test_reveal_refuses_none_visibility_no_row(monkeypatch):
    pushed, recorded = _install_reveal_io(
        monkeypatch, seal_vis=None, db_vis=None, seal_missing=True, row_missing=True
    )
    _refuse(lambda: integrity.reveal_project("p-none"), pushed, recorded)


def test_reveal_refuses_seal_unknown_even_if_row_public(monkeypatch):
    pushed, recorded = _install_reveal_io(
        monkeypatch, seal_vis=None, db_vis="public", seal_missing=True, row_missing=False
    )
    _refuse(lambda: integrity.reveal_project("p-mixed"), pushed, recorded)


def test_reveal_refuses_strictest_when_db_row_is_private(monkeypatch):
    pushed, recorded = _install_reveal_io(monkeypatch, seal_vis="public", db_vis="private")
    _refuse(lambda: integrity.reveal_project("p-mixed-private"), pushed, recorded)


def test_reveal_refuses_private_without_approval(monkeypatch):
    pushed, recorded = _install_reveal_io(monkeypatch, seal_vis="private", db_vis="private")
    _refuse(lambda: integrity.reveal_project("p-private"), pushed, recorded)


def test_reveal_refuses_trivial_quote(monkeypatch):
    pushed, recorded = _install_reveal_io(monkeypatch, seal_vis="private", db_vis="private")
    _refuse(
        lambda: integrity.reveal_project("p-private", owner_msg_id=VALID_MSG_ID, owner_quote="x"),
        pushed, recorded,
    )
    _refuse(
        lambda: integrity.reveal_project("p-private", owner_msg_id=VALID_MSG_ID, owner_quote="   short   "),
        pushed, recorded,
    )


def test_reveal_refuses_missing_msg_id(monkeypatch):
    pushed, recorded = _install_reveal_io(monkeypatch, seal_vis="private", db_vis="private")
    _refuse(
        lambda: integrity.reveal_project("p-private", owner_quote=VALID_QUOTE),
        pushed, recorded,
    )


def test_reveal_refuses_malformed_msg_id(monkeypatch):
    pushed, recorded = _install_reveal_io(monkeypatch, seal_vis="private", db_vis="private")
    for bad in ("", "x", "id with spaces", "id/../x", "--t11u", "t11u!"):
        _refuse(
            lambda bad=bad: integrity.reveal_project(
                "p-private", owner_msg_id=bad, owner_quote=VALID_QUOTE
            ),
            pushed, recorded,
        )


def test_reveal_allows_private_with_valid_approval_and_records(monkeypatch):
    pushed, recorded = _install_reveal_io(monkeypatch, seal_vis="private", db_vis="private")
    assert integrity.reveal_project(
        "p-private", owner_msg_id=VALID_MSG_ID, owner_quote=VALID_QUOTE, actor="cli"
    ) == "sha-ok"
    assert pushed and pushed[0][1] == "reveal p-private"
    assert recorded["resolutions"]
    args = recorded["resolutions"][0]
    joined = " ".join(str(a) for a in args)
    assert VALID_MSG_ID in joined and VALID_QUOTE in joined and "cli" in args
    assert recorded["events"]
    ev_kwargs = recorded["events"][0][1]
    assert ev_kwargs["data"]["owner_msg_id"] == VALID_MSG_ID
    assert ev_kwargs["data"]["owner_quote"] == VALID_QUOTE
    # still no salt in anything we recorded as a refusal (this path succeeded)
    assert "salt" not in VALID_QUOTE.lower()


def test_reveal_allows_public_without_approval(monkeypatch):
    pushed, recorded = _install_reveal_io(monkeypatch, seal_vis="public", db_vis="public")
    assert integrity.reveal_project("p-public") == "sha-ok"
    assert pushed and pushed[0][1] == "reveal p-public"

def test_reveal_cli_records_actor_as_operator_env(monkeypatch):
    """The CLI records actor as operator:{ARCHLAB_OPERATOR}, matching annotate."""
    seen = {}

    def fake_reveal(pid, owner_msg_id=None, owner_quote=None, actor="cli"):
        seen.update(pid=pid, owner_msg_id=owner_msg_id, owner_quote=owner_quote, actor=actor)
        return "sha-ok"

    monkeypatch.setenv("ARCHLAB_OPERATOR", "owner")
    monkeypatch.setattr(integrity, "reveal_project", fake_reveal)
    monkeypatch.setattr(sys, "argv", [
        "studio.main", "reveal", "p-private",
        "--owner-msg-id", VALID_MSG_ID, "--owner-quote", VALID_QUOTE,
    ])
    mainmod.main()
    assert seen["actor"] == "operator:owner"
    assert seen["pid"] == "p-private"
    assert seen["owner_msg_id"] == VALID_MSG_ID
    assert seen["owner_quote"] == VALID_QUOTE


def test_reveal_cli_actor_defaults_to_operator_cli(monkeypatch):
    seen = {}

    def fake_reveal(pid, owner_msg_id=None, owner_quote=None, actor="cli"):
        seen["actor"] = actor
        return "sha-ok"

    monkeypatch.delenv("ARCHLAB_OPERATOR", raising=False)
    monkeypatch.setattr(integrity, "reveal_project", fake_reveal)
    monkeypatch.setattr(sys, "argv", ["studio.main", "reveal", "p-public"])
    mainmod.main()
    assert seen["actor"] == "operator:cli"

