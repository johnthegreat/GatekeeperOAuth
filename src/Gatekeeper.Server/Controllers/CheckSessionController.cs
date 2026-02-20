using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// OIDC Session Management check_session_iframe endpoint.
/// Returns an HTML page with JavaScript for RP-initiated session checking via postMessage.
/// See: OpenID Connect Session Management 1.0 §4.
/// </summary>
[ApiController]
public sealed class CheckSessionController : ControllerBase
{
    private readonly ServerOptions _serverOptions;

    public CheckSessionController(IOptions<ServerOptions> serverOptions)
    {
        _serverOptions = serverOptions.Value;
    }

    /// <summary>
    /// GET /connect/checksession — returns the session management iframe HTML.
    /// </summary>
    [HttpGet("connect/checksession")]
    [Produces("text/html")]
    public IActionResult GetCheckSessionIframe()
    {
        string html = CheckSessionHtml.Replace("__COOKIE_NAME__", AuthorizeController.SsoCookieName);
        return Content(html, "text/html");
    }

    // Static HTML with JavaScript for OIDC Session Management §4.1.
    // The OP iframe receives postMessage from RP with "client_id session_state"
    // and responds with "changed" or "unchanged" based on cookie state.
    private const string CheckSessionHtml = """
        <!DOCTYPE html>
        <html>
        <head><title>OIDC Session Check</title></head>
        <body>
        <script>
        (function() {
            var cookieName = "__COOKIE_NAME__";

            function getCookie(name) {
                var match = document.cookie.match(new RegExp("(^| )" + name + "=([^;]+)"));
                return match ? match[2] : "";
            }

            function computeSessionState(clientId, origin, sessionId, salt) {
                var input = clientId + " " + origin + " " + sessionId + " " + salt;
                return sha256(input).then(function(hash) {
                    return hash + "." + salt;
                });
            }

            function sha256(message) {
                var encoder = new TextEncoder();
                var data = encoder.encode(message);
                return crypto.subtle.digest("SHA-256", data).then(function(buffer) {
                    var array = new Uint8Array(buffer);
                    return Array.from(array).map(function(b) {
                        return b.toString(16).padStart(2, "0");
                    }).join("").toUpperCase();
                });
            }

            window.addEventListener("message", function(e) {
                var parts = (e.data || "").split(" ");
                if (parts.length !== 2) {
                    e.source.postMessage("error", e.origin);
                    return;
                }

                var clientId = parts[0];
                var sessionState = parts[1];
                var dotIdx = sessionState.lastIndexOf(".");
                if (dotIdx < 0) {
                    e.source.postMessage("error", e.origin);
                    return;
                }

                var salt = sessionState.substring(dotIdx + 1);
                var sessionId = getCookie(cookieName);

                if (!sessionId) {
                    e.source.postMessage("changed", e.origin);
                    return;
                }

                computeSessionState(clientId, e.origin, sessionId, salt).then(function(expected) {
                    if (expected === sessionState) {
                        e.source.postMessage("unchanged", e.origin);
                    } else {
                        e.source.postMessage("changed", e.origin);
                    }
                });
            });
        })();
        </script>
        </body>
        </html>
        """;
}
