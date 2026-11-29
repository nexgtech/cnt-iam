"""Global application registration and client credentials (ADR-007, ADR-025, ADR-026).

Applications, redirect URIs and credentials are global tables, so these
functions run in a platform transaction. The exceptions are a SERVICE
application's service principal and membership (tenant-scoped) and session
revocation, for which the tenant context is set explicitly.
All SQL is parameterized.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Literal
from uuid import UUID, uuid4

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from app.core.database import Connection
from app.core.errors import ApiError, precondition_failed
from app.core.pagination import decode_cursor, encode_cursor
from app.domains.applications.jwk import JwkError, validate_public_jwk
from app.domains.applications.models import (
    APP_TRANSITIONS,
    CREDENTIAL_FOR_METHOD,
    ApplicationCreate,
    ApplicationStatus,
    ApplicationStatusChange,
    ApplicationType,
    ApplicationUpdate,
    ClientAuthMethod,
    ClientSecretCredentialCreate,
    CredentialCreate,
    CredentialType,
    MtlsCredentialCreate,
    PublicJwkCredentialCreate,
    RedirectUrisReplace,
    grant_types_for,
    validate_redirect_uri,
)
from app.domains.sessions.revocation import (
    ApplicationRevocationCounts,
    revoke_application_sessions,
)
from app.security.client_secrets import ClientSecretKeyring

Row = dict[str, Any]

APP_AUDIT_FIELDS = (
    "client_id",
    "name",
    "owner_reference",
    "application_type",
    "client_auth_method",
    "grant_types",
    "status",
    "backchannel_logout_uri",
    "service_tenant_id",
    "service_principal_id",
    "version",
)
# Never the digest, and never more of a public key than its identifiers.
CREDENTIAL_AUDIT_FIELDS = (
    "credential_type",
    "kid",
    "cert_thumbprint_s256",
    "status",
    "not_before",
    "expires_at",
    "revoked_at",
)

_APP_COLUMNS = sql.SQL(
    "id, client_id, name, owner_reference, application_type, client_auth_method, grant_types, "
    "status, backchannel_logout_uri, service_tenant_id, service_principal_id, created_at, "
    "updated_at, version"
)
_CREDENTIAL_COLUMNS = sql.SQL(
    "id, application_id, credential_type, kid, public_jwk, cert_thumbprint_s256, "
    "CASE WHEN status = 'ACTIVE' AND expires_at <= now() THEN 'EXPIRED' ELSE status END AS status, "
    "not_before, expires_at, revoked_at, created_at"
)
_APP_SORTS = {"name": "name", "created_at": "created_at", "client_id": "client_id"}
_SERVICE_TENANT_STATUSES = ("PROVISIONING", "ACTIVE")
MAX_ACTIVE_CREDENTIALS = 2  # ADR-025: overlap for rotation
# not_before is compared with the same 60 s skew as token times (ADR-024): a database
# clock that steps back slightly must not make a just-created credential unusable.
_REJECTED_URI = "A redirect URI does not meet the rules for this application type."
_REJECTED_APP = "The application settings do not meet the registration rules."


@contextmanager
def _database_rule(status: int, code: str, detail: str) -> Iterator[None]:
    """Turn a CHECK/trigger rejection (SQLSTATE 23514) into a client error.

    The Python validation mirrors these rules, so this is a backstop: if the two
    ever drift, the caller gets a stable 4xx instead of a 500. The database
    message is not returned, because it can name submitted values.
    """
    try:
        yield
    except psycopg.errors.CheckViolation:
        raise ApiError(status, code, detail) from None


def _conflict(code: str, detail: str) -> ApiError:
    return ApiError(409, code, detail)


def _app_not_found() -> ApiError:
    return ApiError(404, "APPLICATION_NOT_FOUND", "The application was not found.")


# ---------------------------------------------------------------- reads


async def _redirects(conn: Connection, app_id: UUID) -> tuple[list[str], list[str]]:
    rows = await (
        await conn.execute(
            "SELECT uri_type, redirect_uri FROM central_iam.application_redirect_uris "
            "WHERE application_id = %s ORDER BY created_at, redirect_uri",
            (app_id,),
        )
    ).fetchall()
    login = [r["redirect_uri"] for r in rows if r["uri_type"] == "LOGIN"]
    logout = [r["redirect_uri"] for r in rows if r["uri_type"] == "POST_LOGOUT"]
    return login, logout


async def _with_redirects(conn: Connection, row: Row) -> Row:
    login, logout = await _redirects(conn, row["id"])
    return {**row, "redirect_uris": login, "post_logout_redirect_uris": logout}


async def get_application(
    conn: Connection, app_id: UUID, *, for_update: bool = False
) -> Row | None:
    """One application with its redirect URIs."""
    row = await (
        await conn.execute(
            sql.SQL("SELECT {} FROM central_iam.applications WHERE id = %s{}").format(
                _APP_COLUMNS, sql.SQL(" FOR UPDATE") if for_update else sql.SQL("")
            ),
            (app_id,),
        )
    ).fetchone()
    return None if row is None else await _with_redirects(conn, row)


async def list_applications(
    conn: Connection,
    *,
    status: ApplicationStatus | None,
    application_type: ApplicationType | None,
    sort: Literal["name", "created_at", "client_id"],
    order: Literal["asc", "desc"],
    limit: int,
    cursor: str | None,
) -> tuple[list[Row], str | None]:
    """Keyset-paginated listing over an allowlisted sort column."""
    column = sql.Identifier(_APP_SORTS[sort])
    direction = sql.SQL("ASC" if order == "asc" else "DESC")
    comparator = sql.SQL(">" if order == "asc" else "<")
    where: list[sql.Composable] = [sql.SQL("true")]
    params: list[Any] = []
    if status is not None:
        where.append(sql.SQL("status = %s"))
        params.append(status.value)
    if application_type is not None:
        where.append(sql.SQL("application_type = %s"))
        params.append(application_type.value)
    if cursor is not None:
        value, last_id = decode_cursor(cursor)
        cast = sql.SQL("::timestamptz") if sort == "created_at" else sql.SQL("::text")
        where.append(
            sql.SQL("({col}, id) {cmp} (%s{cast}, %s)").format(
                col=column, cmp=comparator, cast=cast
            )
        )
        params.extend([value, last_id])
    query = sql.SQL(
        "SELECT {cols} FROM central_iam.applications WHERE {where} "
        "ORDER BY {col} {dir}, id {dir} LIMIT %s"
    ).format(cols=_APP_COLUMNS, where=sql.SQL(" AND ").join(where), col=column, dir=direction)
    params.append(limit + 1)
    rows = await (await conn.execute(query, params)).fetchall()
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(rows[-1][_APP_SORTS[sort]], rows[-1]["id"])
    return [await _with_redirects(conn, r) for r in rows], next_cursor


# ---------------------------------------------------------------- create / update


async def _insert_redirects(
    conn: Connection, app_id: UUID, login: list[str], logout: list[str]
) -> None:
    for uri_type, uris in (("LOGIN", login), ("POST_LOGOUT", logout)):
        for uri in uris:
            with _database_rule(422, "INVALID_REDIRECT_URI", _REJECTED_URI):
                await conn.execute(
                    "INSERT INTO central_iam.application_redirect_uris "
                    "(application_id, uri_type, redirect_uri) VALUES (%s, %s, %s)",
                    (app_id, uri_type, uri),
                )


async def create_application(conn: Connection, data: ApplicationCreate, actor: UUID) -> Row:
    """Register an application in PENDING, with a generated ``client_id``.

    A SERVICE application also gets its dedicated SERVICE principal and an
    active SERVICE membership in its bound tenant (ADR-026). That leaves the
    transaction's tenant context set to the bound tenant.

    Raises:
        ApiError: 404 if the service tenant doesn't exist, 409 if it can't take services.
    """
    service_principal_id: UUID | None = None
    if data.application_type is ApplicationType.SERVICE:
        assert data.service_tenant_id is not None  # noqa: S101 - enforced by the model
        tenant = await (
            await conn.execute(
                "SELECT status FROM central_iam.tenants WHERE id = %s FOR SHARE",
                (data.service_tenant_id,),
            )
        ).fetchone()
        if tenant is None:
            raise ApiError(404, "TENANT_NOT_FOUND", "The service tenant was not found.")
        if tenant["status"] not in _SERVICE_TENANT_STATUSES:
            raise _conflict(
                "SERVICE_TENANT_NOT_AVAILABLE",
                "A service can only be bound to a PROVISIONING or ACTIVE tenant.",
            )
        service_principal_id = uuid4()
        await conn.execute(
            "INSERT INTO central_iam.principals (id, principal_type) VALUES (%s, 'SERVICE')",
            (service_principal_id,),
        )
        # The membership is tenant-scoped (RLS): switch context to the bound tenant.
        await conn.execute(
            "SELECT central_iam.set_request_context(%s, %s)", (data.service_tenant_id, actor)
        )
        await conn.execute(
            "INSERT INTO central_iam.tenant_memberships "
            "(tenant_id, principal_id, membership_type, source) "
            "VALUES (%s, %s, 'SERVICE', 'PREPROVISIONED')",
            (data.service_tenant_id, service_principal_id),
        )

    with _database_rule(422, "INVALID_APPLICATION", _REJECTED_APP):
        cur = await conn.execute(
            sql.SQL(
                "INSERT INTO central_iam.applications (client_id, name, owner_reference, "
                "application_type, client_auth_method, grant_types, backchannel_logout_uri, "
                "service_tenant_id, service_principal_id) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING {}"
            ).format(_APP_COLUMNS),
            (
                str(uuid4()),
                data.name,
                data.owner_reference,
                data.application_type.value,
                (data.client_auth_method or ClientAuthMethod.NONE).value,
                data.grant_types,
                data.backchannel_logout_uri,
                data.service_tenant_id,
                service_principal_id,
            ),
        )
    row = await cur.fetchone()
    assert row is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    if data.service_tenant_id is not None:
        # Required by the deferred FK fk_application_service_tenant_access: a SERVICE
        # app's bound tenant always has an access row. It starts PENDING; enabling it
        # is a separate, audited decision (tenant application access).
        await conn.execute(
            "INSERT INTO central_iam.application_tenant_access (tenant_id, application_id) "
            "VALUES (%s, %s)",
            (data.service_tenant_id, row["id"]),
        )
    await _insert_redirects(conn, row["id"], data.redirect_uris, data.post_logout_redirect_uris)
    return await _with_redirects(conn, row)


async def _locked_mutable_app(conn: Connection, app_id: UUID, expected_version: int) -> Row:
    before = await get_application(conn, app_id, for_update=True)
    if before is None:
        raise _app_not_found()
    if before["version"] != expected_version:
        raise precondition_failed()
    if before["status"] == ApplicationStatus.RETIRED:
        raise _conflict("APPLICATION_RETIRED", "A retired application cannot be changed.")
    return before


async def update_application(
    conn: Connection, app_id: UUID, expected_version: int, data: ApplicationUpdate
) -> tuple[Row, Row]:
    """Apply a partial update with optimistic concurrency. Returns (before, after)."""
    before = await _locked_mutable_app(conn, app_id, expected_version)
    app_type = ApplicationType(before["application_type"])
    changes: dict[str, Any] = {}
    fields = data.model_fields_set
    if "name" in fields:
        changes["name"] = data.name
    if "owner_reference" in fields:
        changes["owner_reference"] = data.owner_reference
    if "allow_refresh_tokens" in fields:
        if app_type is ApplicationType.SERVICE:
            raise ApiError(
                422, "INVALID_REQUEST", "SERVICE applications cannot use refresh tokens."
            )
        changes["grant_types"] = grant_types_for(
            app_type, allow_refresh_tokens=bool(data.allow_refresh_tokens)
        )
    if "backchannel_logout_uri" in fields:
        if data.backchannel_logout_uri is not None and app_type is not ApplicationType.WEB:
            raise ApiError(
                422,
                "INVALID_REQUEST",
                "Only WEB applications can register a backchannel_logout_uri.",
            )
        changes["backchannel_logout_uri"] = data.backchannel_logout_uri
    assignments = sql.SQL(", ").join(
        sql.SQL("{} = %s").format(sql.Identifier(name)) for name in changes
    )
    with _database_rule(422, "INVALID_APPLICATION", _REJECTED_APP):
        cur = await conn.execute(
            sql.SQL("UPDATE central_iam.applications SET {} WHERE id = %s RETURNING {}").format(
                assignments, _APP_COLUMNS
            ),
            [*changes.values(), app_id],
        )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, await _with_redirects(conn, after)


async def replace_redirect_uris(
    conn: Connection, app_id: UUID, expected_version: int, data: RedirectUrisReplace
) -> tuple[Row, Row]:
    """Replace both redirect URI lists. Bumps the application's version."""
    before = await _locked_mutable_app(conn, app_id, expected_version)
    app_type = ApplicationType(before["application_type"])
    for field, uris in (
        ("redirect_uris", data.redirect_uris),
        ("post_logout_redirect_uris", data.post_logout_redirect_uris),
    ):
        if len(set(uris)) != len(uris):
            raise ApiError(422, "INVALID_REQUEST", f"{field} contains duplicates.")
        for uri in uris:
            try:
                validate_redirect_uri(uri, app_type)
            except ValueError as exc:
                raise ApiError(422, "INVALID_REQUEST", f"{field}: {exc}.") from None
    if (
        before["status"] == ApplicationStatus.ACTIVE
        and app_type is not ApplicationType.SERVICE
        and not data.redirect_uris
    ):
        raise _conflict(
            "REDIRECT_URI_REQUIRED",
            "An active application must keep at least one redirect URI.",
        )
    await conn.execute(
        "DELETE FROM central_iam.application_redirect_uris WHERE application_id = %s", (app_id,)
    )
    await _insert_redirects(conn, app_id, data.redirect_uris, data.post_logout_redirect_uris)
    cur = await conn.execute(
        sql.SQL(
            "UPDATE central_iam.applications SET updated_at = clock_timestamp() "
            "WHERE id = %s RETURNING {}"
        ).format(_APP_COLUMNS),
        (app_id,),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, await _with_redirects(conn, after)


# ---------------------------------------------------------------- lifecycle


async def _activation_blockers(conn: Connection, app: Row) -> list[str]:
    blockers: list[str] = []
    app_type = ApplicationType(app["application_type"])
    if app_type is not ApplicationType.SERVICE and not app["redirect_uris"]:
        blockers.append("register at least one redirect URI")
    if app["client_auth_method"] != ClientAuthMethod.NONE:
        row = await (
            await conn.execute(
                "SELECT EXISTS (SELECT 1 FROM central_iam.application_credentials "
                "WHERE application_id = %s AND status = 'ACTIVE' "
                "AND not_before <= now() + interval '60 seconds' AND expires_at > now()) AS ok",
                (app["id"],),
            )
        ).fetchone()
        if not (row and row["ok"]):
            blockers.append("add an active client credential")
    return blockers


async def _set_service_principal_status(conn: Connection, app: Row, status: str) -> None:
    if app["service_principal_id"] is not None:
        await conn.execute(
            "UPDATE central_iam.principals SET status = %s WHERE id = %s AND status <> 'RETIRED'",
            (status, app["service_principal_id"]),
        )


async def _revoke_sessions_everywhere(
    conn: Connection, app_id: UUID, actor: UUID, reason: str
) -> ApplicationRevocationCounts:
    """End the application's sessions in every tenant, in this one transaction.

    Application sessions are tenant-scoped (RLS), so the context is set to each
    tenant in turn and cleared afterwards. Doing it in the same transaction as
    the status change means either both happen or neither does.
    """
    tenants = await (
        await conn.execute(
            "SELECT id FROM central_iam.tenants WHERE status <> 'RETIRED' ORDER BY id"
        )
    ).fetchall()
    total = ApplicationRevocationCounts()
    for tenant in tenants:
        await conn.execute("SELECT central_iam.set_request_context(%s, %s)", (tenant["id"], actor))
        total = total + await revoke_application_sessions(
            conn, tenant_id=tenant["id"], application_id=app_id, reason=reason
        )
    await conn.execute("SELECT central_iam.set_request_context(NULL, %s)", (actor,))
    return total


async def change_status(
    conn: Connection,
    app_id: UUID,
    expected_version: int,
    change: ApplicationStatusChange,
    actor: UUID,
) -> tuple[Row, Row, ApplicationRevocationCounts, int]:
    """Apply a lifecycle transition.

    Leaving ACTIVE ends the application's sessions in every tenant and queues
    back-channel logout. RETIRED also revokes all of its credentials. A SERVICE
    application's principal follows its status.

    Returns:
        (before, after, session revocation counts, credentials revoked)
    """
    before = await get_application(conn, app_id, for_update=True)
    if before is None:
        raise _app_not_found()
    if before["version"] != expected_version:
        raise precondition_failed()
    current = ApplicationStatus(before["status"])
    target = change.status
    if target not in APP_TRANSITIONS[current]:
        raise _conflict(
            "INVALID_APPLICATION_TRANSITION",
            f"An application cannot move from {current.value} to {target.value}.",
        )
    if target is ApplicationStatus.ACTIVE:
        missing = await _activation_blockers(conn, before)
        if missing:
            raise _conflict(
                "APPLICATION_NOT_READY",
                "The application cannot be activated yet: " + "; ".join(missing) + ".",
            )

    cur = await conn.execute(
        sql.SQL(
            "UPDATE central_iam.applications SET status = %s WHERE id = %s RETURNING {}"
        ).format(_APP_COLUMNS),
        (target.value, app_id),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above

    counts = ApplicationRevocationCounts()
    if current is ApplicationStatus.ACTIVE:
        counts = await _revoke_sessions_everywhere(
            conn, app_id, actor, f"application_{target.value.lower()}"
        )
    revoked_credentials = 0
    if target is ApplicationStatus.RETIRED:
        result = await conn.execute(
            "UPDATE central_iam.application_credentials "
            "SET status = 'REVOKED', revoked_at = now() "
            "WHERE application_id = %s AND status = 'ACTIVE'",
            (app_id,),
        )
        revoked_credentials = result.rowcount
    # Targets are only ever ACTIVE, DISABLED or RETIRED: valid principal statuses too.
    await _set_service_principal_status(conn, before, target.value)
    return before, await _with_redirects(conn, after), counts, revoked_credentials


# ---------------------------------------------------------------- credentials


async def list_credentials(conn: Connection, app_id: UUID) -> list[Row]:
    """All of an application's credentials, newest first (effective status)."""
    return await (
        await conn.execute(
            sql.SQL(
                "SELECT {} FROM central_iam.application_credentials "
                "WHERE application_id = %s ORDER BY created_at DESC, id"
            ).format(_CREDENTIAL_COLUMNS),
            (app_id,),
        )
    ).fetchall()


async def add_credential(
    conn: Connection,
    app_id: UUID,
    request: CredentialCreate,
    keyring_provider: Any,
) -> tuple[Row, str | None]:
    """Add a credential matching the application's auth method.

    ``keyring_provider`` is called only for client secrets, so a missing HMAC key
    does not affect public-key credentials.

    Returns:
        (credential row, the new client secret or None). The secret is never stored.

    Raises:
        ApiError: 404; 409 if retired, mismatched, over the two-credential limit,
            or a duplicate kid/certificate; 422 for an invalid JWK.
    """
    # Lock the application so concurrent adds can't exceed the two-active limit.
    app = await (
        await conn.execute(
            "SELECT id, status, client_auth_method FROM central_iam.applications "
            "WHERE id = %s FOR UPDATE",
            (app_id,),
        )
    ).fetchone()
    if app is None:
        raise _app_not_found()
    if app["status"] == ApplicationStatus.RETIRED:
        raise _conflict("APPLICATION_RETIRED", "A retired application cannot get new credentials.")
    method = ClientAuthMethod(app["client_auth_method"])
    expected_type = CREDENTIAL_FOR_METHOD.get(method)
    requested = {
        PublicJwkCredentialCreate: CredentialType.PUBLIC_JWK,
        ClientSecretCredentialCreate: CredentialType.SECRET_DIGEST,
        MtlsCredentialCreate: CredentialType.MTLS_CERT_THUMBPRINT,
    }[type(request)]
    if expected_type is None:
        raise _conflict(
            "CREDENTIALS_NOT_SUPPORTED",
            "This application is a public client (NONE) and has no credentials.",
        )
    if requested is not expected_type:
        raise _conflict(
            "CREDENTIAL_TYPE_MISMATCH",
            f"This application uses {method.value}; add a {expected_type.value} credential.",
        )

    # Expired credentials no longer count towards the limit.
    await conn.execute(
        "UPDATE central_iam.application_credentials SET status = 'EXPIRED' "
        "WHERE application_id = %s AND status = 'ACTIVE' AND expires_at <= now()",
        (app_id,),
    )
    active = await (
        await conn.execute(
            "SELECT count(*) AS n FROM central_iam.application_credentials "
            "WHERE application_id = %s AND status = 'ACTIVE'",
            (app_id,),
        )
    ).fetchone()
    if active is not None and active["n"] >= MAX_ACTIVE_CREDENTIALS:
        raise _conflict(
            "CREDENTIAL_LIMIT_REACHED",
            "An application can have at most two active credentials. Revoke one first.",
        )

    # Validity uses the database clock, the same clock every check compares against,
    # so a new credential is valid at once even if this process's clock is ahead.
    secret: str | None = None
    values: dict[str, Any] = {
        "kid": None,
        "digest": None,
        "key_version": None,
        "jwk": None,
        "thumb": None,
    }
    if isinstance(request, PublicJwkCredentialCreate):
        try:
            key = validate_public_jwk(request.jwk)
        except JwkError as exc:
            raise ApiError(422, "INVALID_JWK", f"{exc}.") from None
        values.update(kid=key.kid, jwk=Jsonb(key.jwk))
    elif isinstance(request, ClientSecretCredentialCreate):
        keyring: ClientSecretKeyring = keyring_provider()
        secret, digest = keyring.generate()
        values.update(digest=digest.digest, key_version=digest.key_version)
    else:
        values.update(thumb=request.cert_thumbprint_s256)

    try:
        cur = await conn.execute(
            sql.SQL(
                "INSERT INTO central_iam.application_credentials (application_id, "
                "credential_type, kid, secret_digest, secret_key_version, public_jwk, "
                "cert_thumbprint_s256, not_before, expires_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, now(), now() + make_interval(days => %s)) "
                "RETURNING {}"
            ).format(_CREDENTIAL_COLUMNS),
            (
                app_id,
                requested.value,
                values["kid"],
                values["digest"],
                values["key_version"],
                values["jwk"],
                values["thumb"],
                request.valid_days,
            ),
        )
    except psycopg.errors.CheckViolation:
        raise _conflict(
            "CREDENTIAL_REJECTED",
            "The credential does not fit this application (type, lifetime or the "
            "two-active limit).",
        ) from None
    except psycopg.errors.UniqueViolation as exc:
        if exc.diag.constraint_name == "uq_credential_app_kid":
            raise _conflict(
                "CREDENTIAL_KID_EXISTS", "This application already has a key with that kid."
            ) from None
        raise _conflict(
            "CERTIFICATE_IN_USE", "That certificate is already registered to an application."
        ) from None
    row = await cur.fetchone()
    assert row is not None  # noqa: S101 - INSERT ... RETURNING always yields a row
    return row, secret


async def revoke_credential(conn: Connection, app_id: UUID, credential_id: UUID) -> tuple[Row, Row]:
    """Revoke one credential. Returns (before, after).

    Raises:
        ApiError: 404; 409 if it isn't active, or if it is the last usable
            credential of an ACTIVE application (add the replacement first).
    """
    app = await (
        await conn.execute(
            "SELECT status, client_auth_method FROM central_iam.applications "
            "WHERE id = %s FOR UPDATE",
            (app_id,),
        )
    ).fetchone()
    if app is None:
        raise _app_not_found()
    before = await (
        await conn.execute(
            sql.SQL(
                "SELECT {} FROM central_iam.application_credentials "
                "WHERE id = %s AND application_id = %s FOR UPDATE"
            ).format(_CREDENTIAL_COLUMNS),
            (credential_id, app_id),
        )
    ).fetchone()
    if before is None:
        raise ApiError(404, "CREDENTIAL_NOT_FOUND", "The credential was not found.")
    if before["status"] != "ACTIVE":
        raise _conflict("CREDENTIAL_NOT_ACTIVE", "The credential is already revoked or expired.")
    if app["status"] == ApplicationStatus.ACTIVE:
        others = await (
            await conn.execute(
                "SELECT count(*) AS n FROM central_iam.application_credentials "
                "WHERE application_id = %s AND id <> %s AND status = 'ACTIVE' "
                "AND not_before <= now() + interval '60 seconds' AND expires_at > now()",
                (app_id, credential_id),
            )
        ).fetchone()
        if others is not None and others["n"] == 0:
            raise _conflict(
                "LAST_ACTIVE_CREDENTIAL",
                "This is the application's only usable credential. Add the replacement "
                "first, or disable the application.",
            )
    cur = await conn.execute(
        sql.SQL(
            "UPDATE central_iam.application_credentials SET status = 'REVOKED', revoked_at = now() "
            "WHERE id = %s RETURNING {}"
        ).format(_CREDENTIAL_COLUMNS),
        (credential_id,),
    )
    after = await cur.fetchone()
    assert after is not None  # noqa: S101 - row was locked above
    return before, after
