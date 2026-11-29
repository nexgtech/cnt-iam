"""Minimal HTML pages for the browser flow. Never reflects request input except
through html.escape, and never reveals tenant configuration (BRD 12.3)."""

from html import escape

from fastapi.responses import HTMLResponse

_STYLE = (
    "body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f6f7f9;"
    "color:#191919;display:flex;justify-content:center;padding:64px 16px}"
    "main{background:#fff;border:1px solid #e3e6ea;border-radius:12px;max-width:420px;"
    "width:100%;padding:32px}h1{font-size:20px;margin:0 0 12px}p{color:#555;line-height:1.5}"
    "input{width:100%;box-sizing:border-box;font:inherit;padding:10px;border:1px solid #c2c8d0;"
    "border-radius:6px;margin:8px 0 16px}button{font:inherit;background:#1d4ed8;color:#fff;"
    "border:0;border-radius:6px;padding:10px 16px;cursor:pointer}.err{color:#b42318}"
    "small{color:#777}"
)
_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'",
    "Referrer-Policy": "no-referrer",
}


def _page(title: str, body: str, status: int) -> HTMLResponse:
    html = (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><main>{body}</main></body></html>"
    )
    return HTMLResponse(html, status_code=status, headers=_HEADERS)


def error_page(correlation_id: str | None, status: int = 400) -> HTMLResponse:
    """The generic sign-in error page (no redirect, no detail)."""
    ref = f"<p><small>Reference: {escape(correlation_id)}</small></p>" if correlation_id else ""
    return _page(
        "Sign-in error",
        "<h1>We can't sign you in from this link</h1>"
        "<p>The application's sign-in request isn't valid. Go back to the application and "
        f"try again, or contact its support team.</p>{ref}",
        status,
    )


def organization_page(csrf_token: str, *, not_found: bool, status: int = 200) -> HTMLResponse:
    """Ask for a work email or organization key (ADR-021 step 4)."""
    message = (
        "<p class='err'>We couldn't find an organization for that. Check it and try again.</p>"
        if not_found
        else ""
    )
    return _page(
        "Find your organization",
        "<h1>Sign in to your organization</h1>"
        "<p>Enter your work email address or your organization key.</p>"
        f"{message}"
        "<form method='post' action='/iam/authorize/organization'>"
        f"<input type='hidden' name='csrf' value='{escape(csrf_token)}'>"
        "<label for='org'>Work email or organization key</label>"
        "<input id='org' name='organization' autocomplete='username' required maxlength='254'>"
        "<button type='submit'>Continue</button></form>",
        status,
    )


def signed_in_page(
    *,
    display_name: str | None,
    email: str | None,
    principal_id: str,
    assurance_level: str,
    is_guest: bool,
    jit_created: bool,
    session: str,
) -> HTMLResponse:
    """LOCAL ONLY: confirms the Entra sign-in was validated and mapped (Sprint 2 step 4).

    Shows identifiers only, never tokens or the session cookie. Replaced by the
    authorization-code response (Sprint 3).
    """
    rows = [
        ("Name", display_name or "-"),
        ("Email (display only)", email or "-"),
        ("Central IAM principal", principal_id),
        ("Assurance", assurance_level),
        ("Guest", "yes" if is_guest else "no"),
        ("Membership", "created just now (JIT)" if jit_created else "existing"),
        ("SSO session", session),
    ]
    table = "".join(f"<p><small>{escape(k)}</small><br>{escape(v)}</p>" for k, v in rows)
    return _page(
        "Sign-in verified",
        "<h1>Entra sign-in verified</h1>"
        "<p>Local development only. The return to the application (authorization "
        "code) arrives in Sprint 3.</p>" + table,
        200,
    )
