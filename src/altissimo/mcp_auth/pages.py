"""Zero-JS HTML consent/error page renderers and strict security response headers."""

from __future__ import annotations

import html
import secrets
from urllib.parse import urlparse

from starlette.responses import HTMLResponse

from altissimo.mcp_auth.config import CONSENT_PATH, MAX_CLIENT_NAME_LEN
from altissimo.mcp_auth.presets import is_loopback_http_uri


def security_headers(*, style_nonce: str | None = None) -> dict[str, str]:
    """Return strict no-JS, clickjacking-proof headers for HTML and redirect OAuth responses."""
    if style_nonce is not None:
        csp = (
            "default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; "
            f"style-src 'nonce-{style_nonce}'; frame-ancestors 'none'"
        )
    else:
        csp = "default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    return {
        "Content-Security-Policy": csp,
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cache-Control": "no-store",
    }


def render_error_page(
    *,
    server_name: str,
    title: str,
    message: str,
    support_text: str | None = None,
    status_code: int = 400,
) -> HTMLResponse:
    """Render an escaped zero-JS HTML error page with strict CSP headers."""
    style_nonce = secrets.token_urlsafe(16)
    escaped_server = html.escape(server_name, quote=True)
    escaped_title = html.escape(title, quote=True)
    escaped_msg = html.escape(message, quote=True)
    support_html = f'    <p class="note">{html.escape(support_text, quote=True)}</p>\n' if support_text else ""
    body = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>{escaped_title} — {escaped_server}</title>\n"
        f'  <style nonce="{style_nonce}">'
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.25rem;"
        "color:#1f2937;line-height:1.5}"
        ".card{border:1px solid #fca5a5;border-radius:10px;padding:1.5rem;background:#fff}"
        "h1{font-size:1.25rem;margin-top:0;color:#991b1b}"
        ".note{font-size:0.9rem;color:#4b5563}"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '  <main class="card">\n'
        f"    <h1>{escaped_title}</h1>\n"
        f"    <p>{escaped_msg}</p>\n"
        f"{support_html}"
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )
    return HTMLResponse(
        content=body,
        status_code=status_code,
        headers=security_headers(style_nonce=style_nonce),
    )


def render_consent_page(
    *,
    server_name: str,
    client_type: str,
    client_name: str | None,
    cimd_host: str | None,
    redirect_uri: str,
    raw_state: str,
    csrf_hash: str,
    consent_path: str = CONSENT_PATH,
) -> HTMLResponse:
    """Render the zero-JS per-client consent page with spoof-resistant DCR/CIMD labeling."""
    parsed_redirect = urlparse(redirect_uri)
    redirect_host = parsed_redirect.netloc or parsed_redirect.hostname or redirect_uri

    clean_name = (
        client_name.strip()[:MAX_CLIENT_NAME_LEN] if isinstance(client_name, str) and client_name.strip() else ""
    )
    escaped_host = html.escape(redirect_host, quote=True)
    escaped_uri = html.escape(redirect_uri, quote=True)
    escaped_server = html.escape(server_name, quote=True)

    client_details_html = ""
    if client_type == "cimd":
        escaped_cimd_host = html.escape(
            cimd_host.strip() if isinstance(cimd_host, str) and cimd_host.strip() else redirect_host,
            quote=True,
        )
        name_part = f"<strong>{html.escape(clean_name, quote=True)}</strong> " if clean_name else "an MCP client "
        prompt_html = (
            f"Allow {name_part}from verified host <code>{escaped_cimd_host}</code> to access {escaped_server}?"
        )
        client_details_html = f'    <p class="note">Verified client ID host: <code>{escaped_cimd_host}</code></p>\n'
    elif client_type == "static":
        name_part = f"<strong>{html.escape(clean_name, quote=True)}</strong>" if clean_name else "Configured MCP client"
        prompt_html = f"Allow {name_part} (<code>{escaped_host}</code>) to access {escaped_server}?"
    else:
        # DCR clients are self-registered and unverified: anchor trust on server-verified redirect host.
        prompt_html = (
            f"Allow an <strong>unverified client</strong> redirecting to <code>{escaped_host}</code> "
            f"to access {escaped_server}?"
        )
        client_details_html = (
            '    <p class="unverified"><strong>Unverified client:</strong> This client registered dynamically. '
            f"Verify the callback host <code>{escaped_host}</code> before approving.</p>\n"
        )
        if clean_name:
            client_details_html += (
                f'    <p class="note">Self-reported client name: {html.escape(clean_name, quote=True)}</p>\n'
            )

    loopback_warn_html = ""
    if is_loopback_http_uri(redirect_uri):
        loopback_warn_html = (
            '    <p class="warn"><strong>Localhost callback warning:</strong> '
            "Any app on this computer can use this callback. Approve only if you started "
            "this sign-in just now.</p>\n"
        )

    style_nonce = secrets.token_urlsafe(16)
    escaped_state = html.escape(raw_state, quote=True)
    escaped_csrf_hash = html.escape(csrf_hash, quote=True)
    escaped_action = html.escape(consent_path, quote=True)

    body = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>Authorize {escaped_server}</title>\n"
        f'  <style nonce="{style_nonce}">'
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.25rem;"
        "color:#1f2937;line-height:1.5}"
        ".card{border:1px solid #d1d5db;border-radius:10px;padding:1.5rem;background:#fff}"
        "h1{font-size:1.25rem;margin-top:0}"
        "code{background:#f3f4f6;padding:0.1rem 0.35rem;border-radius:4px;word-break:break-all}"
        ".note{font-size:0.9rem;color:#4b5563}"
        ".unverified{font-size:0.9rem;color:#1e3a8a;background:#eff6ff;border:1px solid #93c5fd;"
        "border-radius:6px;padding:0.65rem 0.85rem}"
        ".warn{font-size:0.9rem;color:#92400e;background:#fffbeb;border:1px solid #fcd34d;"
        "border-radius:6px;padding:0.65rem 0.85rem}"
        ".actions{display:flex;gap:0.75rem;margin-top:1.25rem}"
        "button{padding:0.6rem 1.1rem;border-radius:6px;font-size:0.95rem;cursor:pointer;border:1px solid #d1d5db}"
        ".approve{background:#111827;color:#fff;border-color:#111827}"
        ".deny{background:#fff;color:#1f2937}"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '  <main class="card">\n'
        f"    <h1>Authorize {escaped_server}</h1>\n"
        f"    <p>{prompt_html}</p>\n"
        f"{client_details_html}"
        f'    <p class="note">Callback URL: <code>{escaped_uri}</code></p>\n'
        f"{loopback_warn_html}"
        '    <p class="note">Only approve if you personally started this connection. '
        "Next, you will sign in to confirm your account.</p>\n"
        f'    <form method="post" action="{escaped_action}">\n'
        f'      <input type="hidden" name="state" value="{escaped_state}">\n'
        f'      <input type="hidden" name="csrf_hash" value="{escaped_csrf_hash}">\n'
        '      <div class="actions">\n'
        '        <button class="approve" type="submit" name="decision" value="approve">'
        "Approve &amp; Continue</button>\n"
        '        <button class="deny" type="submit" name="decision" value="deny">Deny</button>\n'
        "      </div>\n"
        "    </form>\n"
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )
    return HTMLResponse(
        content=body,
        status_code=200,
        headers=security_headers(style_nonce=style_nonce),
    )
