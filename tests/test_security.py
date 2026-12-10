import io
import sqlite3

import pytest

from app import create_app, verify_audit_chain


@pytest.fixture
def app(tmp_path):
    application = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-session-secret",
            "AUDIT_HMAC_KEY": "test-audit-secret",
            "DATABASE": str(tmp_path / "trustvault.sqlite"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
        }
    )
    yield application


@pytest.fixture
def clients(app):
    return app.test_client(), app.test_client(), app.test_client()


def register(client, email):
    client.get("/signup")
    with client.session_transaction() as browser_session:
        token = browser_session["csrf_token"]
    response = client.post(
        "/signup",
        data={
            "csrf_token": token,
            "email": email,
            "password": "a-very-long-test-password",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200


def sign_in(client, email):
    client.get("/login")
    with client.session_transaction() as browser_session:
        token = browser_session["csrf_token"]
    response = client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": email,
            "password": "a-very-long-test-password",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200


def csrf(client):
    with client.session_transaction() as browser_session:
        return browser_session["csrf_token"]


def upload(client, name="confidential.txt", contents=b"secret content"):
    response = client.post(
        "/documents/upload",
        data={"csrf_token": csrf(client), "file": (io.BytesIO(contents), name)},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert response.status_code == 200
    with client.application.app_context():
        from app import get_db

        return get_db().execute(
            "SELECT id FROM documents ORDER BY created_at DESC LIMIT 1"
        ).fetchone()["id"]


def share(client, document_id, email, permission):
    return client.post(
        f"/documents/{document_id}/share",
        data={
            "csrf_token": csrf(client),
            "email": email,
            "permission": permission,
        },
    )


def test_private_document_cannot_be_opened_by_another_account(clients, app):
    owner, stranger, _ = clients
    register(owner, "owner@example.test")
    register(stranger, "stranger@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(stranger, "stranger@example.test")
    document_id = upload(owner)

    for path in (
        f"/documents/{document_id}/view",
        f"/documents/{document_id}/download",
    ):
        assert stranger.get(path).status_code == 404

    with app.app_context():
        from app import get_db

        actions = [
            row["action"]
            for row in get_db().execute(
                "SELECT action FROM audit_log WHERE document_id = ?", (document_id,)
            )
        ]
    assert actions == ["upload"]


def test_view_permission_allows_view_but_not_download(clients):
    owner, viewer, _ = clients
    register(owner, "owner@example.test")
    register(viewer, "viewer@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(viewer, "viewer@example.test")
    document_id = upload(owner)

    assert share(owner, document_id, "viewer@example.test", "view").status_code == 302
    viewed = viewer.get(f"/documents/{document_id}/view")
    assert viewed.status_code == 200
    assert viewed.data == b"secret content"
    assert viewer.get(f"/documents/{document_id}/download").status_code == 404


def test_download_grant_works_then_revoke_immediately_denies_old_urls(clients):
    owner, recipient, _ = clients
    register(owner, "owner@example.test")
    register(recipient, "recipient@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(recipient, "recipient@example.test")
    document_id = upload(owner)

    assert share(owner, document_id, "recipient@example.test", "download").status_code == 302
    assert recipient.get(f"/documents/{document_id}/view").status_code == 200
    assert recipient.get(f"/documents/{document_id}/download").status_code == 200
    with owner.application.app_context():
        from app import get_db

        recipient_id = get_db().execute(
            "SELECT id FROM users WHERE email = 'recipient@example.test'"
        ).fetchone()["id"]
    revoked = owner.post(
        f"/documents/{document_id}/revoke/{recipient_id}",
        data={"csrf_token": csrf(owner)},
    )
    assert revoked.status_code == 302
    assert recipient.get(f"/documents/{document_id}/view").status_code == 404
    assert recipient.get(f"/documents/{document_id}/download").status_code == 404
    with owner.application.app_context():
        from app import get_db

        assert [
            row["action"]
            for row in get_db().execute(
                """SELECT action FROM audit_log
                   WHERE document_id = ? ORDER BY sequence""",
                (document_id,),
            )
        ] == ["upload", "share", "view", "download", "revoke"]


def test_non_owner_cannot_share_revoke_or_delete_someone_elses_document(clients, app):
    owner, attacker, recipient = clients
    register(owner, "owner@example.test")
    register(attacker, "attacker@example.test")
    register(recipient, "recipient@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(attacker, "attacker@example.test")
    document_id = upload(owner)
    with app.app_context():
        from app import get_db

        recipient_id = get_db().execute(
            "SELECT id FROM users WHERE email = 'recipient@example.test'"
        ).fetchone()["id"]

    assert share(attacker, document_id, "recipient@example.test", "download").status_code == 404
    assert attacker.post(
        f"/documents/{document_id}/revoke/{recipient_id}",
        data={"csrf_token": csrf(attacker)},
    ).status_code == 404
    assert attacker.post(
        f"/documents/{document_id}/delete",
        data={"csrf_token": csrf(attacker)},
    ).status_code == 404
    assert owner.get(f"/documents/{document_id}/view").status_code == 200


def test_deleted_file_stops_serving_but_its_audit_trail_remains(clients):
    owner, recipient, _ = clients
    register(owner, "owner@example.test")
    register(recipient, "recipient@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(recipient, "recipient@example.test")
    document_id = upload(owner)
    share(owner, document_id, "recipient@example.test", "download")
    with owner.application.app_context():
        from app import get_db

        owner_id = get_db().execute(
            "SELECT id FROM users WHERE email = 'owner@example.test'"
        ).fetchone()["id"]
    response = owner.post(
        f"/documents/{document_id}/delete",
        data={"csrf_token": csrf(owner)},
    )
    assert response.status_code == 302
    assert owner.get(f"/documents/{document_id}/view").status_code == 404
    assert recipient.get(f"/documents/{document_id}/download").status_code == 404
    audit = owner.get(f"/documents/{document_id}/audit")
    assert audit.status_code == 200
    assert b"Delete" in audit.data
    assert recipient.get(f"/documents/{document_id}/audit").status_code == 404
    with owner.application.app_context():
        from app import get_db

        document = get_db().execute(
            "SELECT owner_id, deleted_at FROM documents WHERE id = ?", (document_id,)
        ).fetchone()
        assert document["owner_id"] == owner_id
        assert document["deleted_at"]


def test_admin_can_list_and_read_audit_logs_but_regular_users_cannot(clients, app):
    owner, admin, _ = clients
    register(owner, "owner@example.test")
    register(admin, "admin@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(admin, "admin@example.test")
    document_id = upload(owner)

    assert admin.get("/admin/audit").status_code == 403
    assert admin.get(f"/documents/{document_id}/audit").status_code == 404
    with app.app_context():
        from app import get_db

        get_db().execute(
            "UPDATE users SET role = 'admin' WHERE email = 'admin@example.test'"
        )
        get_db().commit()
    index = admin.get("/admin/audit")
    assert index.status_code == 200
    assert b"confidential.txt" in index.data
    assert admin.get(f"/documents/{document_id}/audit").status_code == 200


def test_audit_entries_are_chained_and_application_cannot_edit_or_delete_them(
    clients, app
):
    owner, recipient, _ = clients
    register(owner, "owner@example.test")
    register(recipient, "recipient@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(recipient, "recipient@example.test")
    document_id = upload(owner)
    share(owner, document_id, "recipient@example.test", "download")
    recipient.get(f"/documents/{document_id}/view")
    recipient.get(f"/documents/{document_id}/download")

    with app.app_context():
        from app import get_db

        db = get_db()
        rows = db.execute(
            """SELECT action, actor_id, actor_label, occurred_at
               FROM audit_log WHERE document_id = ? ORDER BY sequence""",
            (document_id,),
        ).fetchall()
        assert [row["action"] for row in rows] == [
            "upload",
            "share",
            "view",
            "download",
        ]
        assert all(row["actor_id"] is not None for row in rows)
        assert all(row["actor_label"].endswith("@example.test") for row in rows)
        assert all(row["occurred_at"] for row in rows)
        assert verify_audit_chain()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute("UPDATE audit_log SET action = 'forged' WHERE sequence = 1")
        db.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute("DELETE FROM audit_log WHERE sequence = 1")
        db.rollback()

        db.execute("DROP TRIGGER audit_log_no_update")
        db.execute("UPDATE audit_log SET action = 'forged' WHERE sequence = 1")
        db.commit()
        assert not verify_audit_chain()


def test_login_actions_are_audited_once(clients, app):
    user, _, _ = clients
    register(user, "login@example.test")
    user.get("/login")
    with user.session_transaction() as browser_session:
        token = browser_session["csrf_token"]
    user.post(
        "/login",
        data={
            "csrf_token": token,
            "email": "login@example.test",
            "password": "incorrect-password",
        },
    )
    sign_in(user, "login@example.test")
    with app.app_context():
        from app import get_db

        rows = get_db().execute(
            "SELECT action, actor_label, actor_id, document_id FROM audit_log"
        ).fetchall()
        user_id = get_db().execute(
            "SELECT id FROM users WHERE email = 'login@example.test'"
        ).fetchone()["id"]
    assert [
        (row["action"], row["actor_label"], row["document_id"])
        for row in rows
    ] == [
        ("login_failed", "login@example.test", None),
        ("login", "login@example.test", None),
    ]
    assert rows[0]["actor_id"] is None
    assert rows[1]["actor_id"] == user_id


def test_sessions_are_server_stored_rotated_at_login_and_removed_at_logout(clients, app):
    client, _, _ = clients
    register(client, "session@example.test")
    client.get("/login")
    with client.session_transaction() as browser_session:
        token = browser_session["csrf_token"]
    before_login_cookie = client.get_cookie("session").value

    client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": "session@example.test",
            "password": "a-very-long-test-password",
        },
    )
    after_login_cookie = client.get_cookie("session").value
    assert before_login_cookie != after_login_cookie
    assert "user_id" not in after_login_cookie
    with app.app_context():
        from app import get_db

        assert get_db().execute(
            "SELECT COUNT(*) FROM server_sessions"
        ).fetchone()[0] == 1
    client.post("/logout", data={"csrf_token": csrf(client)})
    with app.app_context():
        from app import get_db

        assert get_db().execute(
            "SELECT COUNT(*) FROM server_sessions"
        ).fetchone()[0] == 0


def test_missing_csrf_token_rejects_mutation_without_creating_a_document(clients, app):
    client, _, _ = clients
    register(client, "csrf@example.test")
    sign_in(client, "csrf@example.test")
    response = client.post(
        "/documents/upload",
        data={"file": (io.BytesIO(b"should not persist"), "private.txt")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    with app.app_context():
        from app import get_db

        assert get_db().execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 0


def test_admin_cannot_bypass_document_ownership_or_manage_documents(clients, app):
    owner, admin, recipient = clients
    register(owner, "owner@example.test")
    register(admin, "admin@example.test")
    register(recipient, "recipient@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(admin, "admin@example.test")
    document_id = upload(owner)

    with app.app_context():
        from app import get_db

        db = get_db()
        db.execute(
            "UPDATE users SET role = 'admin' WHERE email = 'admin@example.test'"
        )
        recipient_id = db.execute(
            "SELECT id FROM users WHERE email = 'recipient@example.test'"
        ).fetchone()["id"]
        db.commit()

    # G1: admin is not implicitly authorized to read document contents.
    assert admin.get(f"/documents/{document_id}/view").status_code == 404
    assert admin.get(f"/documents/{document_id}/download").status_code == 404

    # G4: admin cannot grant, revoke, or delete another user's document.
    assert share(admin, document_id, "recipient@example.test", "download").status_code == 404
    assert admin.post(
        f"/documents/{document_id}/revoke/{recipient_id}",
        data={"csrf_token": csrf(admin)},
    ).status_code == 404
    assert admin.post(
        f"/documents/{document_id}/delete",
        data={"csrf_token": csrf(admin)},
    ).status_code == 404

    with app.app_context():
        from app import get_db

        db = get_db()
        document = db.execute(
            "SELECT owner_id, deleted_at FROM documents WHERE id = ?",
            (document_id,),
        ).fetchone()
        assert document["deleted_at"] is None
        assert db.execute(
            "SELECT COUNT(*) FROM shares WHERE document_id = ?", (document_id,)
        ).fetchone()[0] == 0

    # The real owner retains access; admin audit access remains a separate capability.
    assert owner.get(f"/documents/{document_id}/view").status_code == 200
    assert admin.get("/admin/audit").status_code == 200
    assert admin.get(f"/documents/{document_id}/audit").status_code == 200


def test_permission_downgrade_takes_effect_on_the_next_request(clients):
    owner, recipient, _ = clients
    register(owner, "owner@example.test")
    register(recipient, "recipient@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(recipient, "recipient@example.test")
    document_id = upload(owner)

    assert share(owner, document_id, "recipient@example.test", "download").status_code == 302
    assert recipient.get(f"/documents/{document_id}/download").status_code == 200

    assert share(owner, document_id, "recipient@example.test", "view").status_code == 302
    assert recipient.get(f"/documents/{document_id}/view").status_code == 200
    assert recipient.get(f"/documents/{document_id}/download").status_code == 404


def test_audit_chain_detects_middle_entry_deletion(clients, app):
    owner, recipient, _ = clients
    register(owner, "owner@example.test")
    register(recipient, "recipient@example.test")
    sign_in(owner, "owner@example.test")
    sign_in(recipient, "recipient@example.test")
    document_id = upload(owner)
    assert share(owner, document_id, "recipient@example.test", "download").status_code == 302
    assert recipient.get(f"/documents/{document_id}/view").status_code == 200

    with app.app_context():
        from app import get_db

        db = get_db()
        assert verify_audit_chain()
        db.execute("DROP TRIGGER audit_log_no_delete")
        share_sequence = db.execute(
            "SELECT sequence FROM audit_log WHERE document_id = ? AND action = 'share'",
            (document_id,),
        ).fetchone()["sequence"]
        db.execute("DELETE FROM audit_log WHERE sequence = ?", (share_sequence,))
        db.commit()
        assert not verify_audit_chain()


def test_audit_append_fails_closed_after_integrity_failure(clients, app):
    owner, _, _ = clients
    register(owner, "owner@example.test")
    sign_in(owner, "owner@example.test")
    document_id = upload(owner)

    with app.app_context():
        from app import get_db, record_audit

        db = get_db()
        db.execute("DROP TRIGGER audit_log_no_update")
        db.execute("UPDATE audit_log SET action = 'forged' WHERE action = 'upload'")
        db.commit()
        with pytest.raises(RuntimeError, match="integrity check failed"):
            record_audit("another_event", document_id)
        db.rollback()

def test_login_is_blocked_after_five_failed_attempts(app):
    client = app.test_client()
    register(client, "ratelimit@example.test")

    for _ in range(5):
        client.get("/login")
        response = client.post(
            "/login",
            data={
                "csrf_token": csrf(client),
                "email": "ratelimit@example.test",
                "password": "wrong-password",
            },
        )
        assert response.status_code == 200

    # Even the correct password must be rejected during the lockout.
    client.get("/login")
    client.post(
        "/login",
        data={
            "csrf_token": csrf(client),
            "email": "ratelimit@example.test",
            "password": "a-very-long-test-password",
        },
    )

    with client.session_transaction() as browser_session:
        assert "user_id" not in browser_session



def test_login_rate_limit_is_isolated_per_email(app):
    client = app.test_client()

    register(client, "first@example.test")
    register(client, "second@example.test")

    # First account reaches the lockout threshold.
    for _ in range(5):
        client.get("/login")
        response = client.post(
            "/login",
            data={
                "csrf_token": csrf(client),
                "email": "first@example.test",
                "password": "wrong-password",
            },
        )
        assert response.status_code == 200

    # Second account must still be able to log in.
    client.get("/login")
    response = client.post(
        "/login",
        data={
            "csrf_token": csrf(client),
            "email": "second@example.test",
            "password": "a-very-long-test-password",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200

    with client.session_transaction() as browser_session:
        assert "user_id" in browser_session

    # Log out before testing the locked account.
    client.get("/logout")

    # First account must remain locked even with the correct password.
    client.get("/login")
    response = client.post(
        "/login",
        data={
            "csrf_token": csrf(client),
            "email": "first@example.test",
            "password": "a-very-long-test-password",
        },
    )
    assert response.status_code == 200

    with client.session_transaction() as browser_session:
        assert "user_id" not in browser_session

    # Second account must still be able to log in.
    
def test_login_rate_limit_is_isolated_per_email(app):
    client = app.test_client()

    register(client, "first@example.test")
    register(client, "second@example.test")

    # Lock the first account after five failed attempts.
    for _ in range(5):
        client.get("/login")
        response = client.post(
            "/login",
            data={
                "csrf_token": csrf(client),
                "email": "first@example.test",
                "password": "wrong-password",
            },
        )
        assert response.status_code == 200

    # Second account must still be able to log in.
    client.get("/login")
    response = client.post(
        "/login",
        data={
            "csrf_token": csrf(client),
            "email": "second@example.test",
            "password": "a-very-long-test-password",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200

    with client.session_transaction() as browser_session:
        assert "user_id" in browser_session

    # Log out using POST.
    client.post(
        "/logout",
        data={"csrf_token": csrf(client)},
    )

    # First account must remain locked.
    client.get("/login")
    response = client.post(
        "/login",
        data={
            "csrf_token": csrf(client),
            "email": "first@example.test",
            "password": "a-very-long-test-password",
        },
    )
    assert response.status_code == 200

    with client.session_transaction() as browser_session:
        assert "user_id" not in browser_session

    # Second account must still be able to log in.
    client.get("/login")
    response = client.post(
        "/login",
        data={
            "csrf_token": csrf(client),
            "email": "second@example.test",
            "password": "a-very-long-test-password",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200

    with client.session_transaction() as browser_session:
        assert "user_id" in browser_session
