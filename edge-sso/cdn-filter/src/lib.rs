use std::cell::Cell;
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};

use fastedge::proxywasm::secret;
use proxy_wasm::traits::*;
use proxy_wasm::types::{Action, ContextType, LogLevel};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Verifier as _;

// Identity-delivery variant, selected at runtime via SSO_VARIANT so one wasm
// binary serves all three deployments. Each variant pins its own JWT
// algorithm (a token can never select its own verification path — see
// verify_jwt) and behavior for cookie stripping / header injection.
#[derive(Clone, Copy, PartialEq)]
enum Variant {
    GateOnly,
    Cookie,
    Header,
}

impl Variant {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "gate-only" => Some(Variant::GateOnly),
            "cookie" => Some(Variant::Cookie),
            "header" => Some(Variant::Header),
            _ => None,
        }
    }

    // cookie: the origin holds only a public key, so it must be
    // asymmetric (ES256). gate-only/header: the filter is the only verifier,
    // so a symmetric secret (HS256) is fine.
    fn expected_alg(self) -> &'static str {
        match self {
            Variant::Cookie => "ES256",
            Variant::GateOnly | Variant::Header => "HS256",
        }
    }

    // gate-only and header: strip the session cookie so origins never see
    // the raw JWT. cookie: the origin needs it, so leave it in place.
    fn strip_session_cookie(self) -> bool {
        !matches!(self, Variant::Cookie)
    }

    // header only: inject identity as x-sso-* request headers.
    fn inject_user_header(self) -> bool {
        matches!(self, Variant::Header)
    }
}

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
        Box::new(SsoGuardRoot)
    });
}}

struct SsoGuardRoot;

impl Context for SsoGuardRoot {}

impl RootContext for SsoGuardRoot {
    fn create_http_context(&self, _: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(SsoGuard))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

struct SsoGuard;

impl Context for SsoGuard {}

const DEFAULT_AUTH_PREFIX: &str = "/auth";
const DEFAULT_COOKIE: &str = "__Host-sso_session";
// Cookies the origin never gets, in any variant: the auth-app's pending-login
// cookies (Path=/, and the OAuth ones carry the PKCE verifier).
const NEVER_FORWARD: [&str; 6] = [
    "__Host-gg_oauth_state",
    "__Host-ms_oauth_state",
    "__Host-gh_oauth_state",
    "__Host-fb_oauth_state",
    "__Host-saml_req",
    "saml_relay",
];
// The previous default session cookie: browsers keep it after an upgrade while its
// token is still valid. An origin may use this name for a cookie of its own, so it
// is dropped only when the value verifies as one of this gate's sessions.
const LEGACY_COOKIE: &str = "sso_session";
// A request can repeat the old cookie name many times; only this many values are
// verified, and any further ones are dropped unread.
const MAX_LEGACY_CHECKS: u32 = 4;
// Forward clock-skew tolerance for the iat check. A token we sign should never
// carry an issued-at in the future; allow a small skew between the auth-app and
// the edge before treating a future iat as a fault and failing closed.
const CLOCK_SKEW_SECS: u64 = 60;

// The header variant injects identity as x-sso-* request headers (x-sso-user
// plus per-claim headers). Each is cleared/injected via SsoGuard::put_user_header
// so a client cannot smuggle a spoofed copy past the filter, while respecting
// the CDN's request-header propagation rules (see that method). Any other
// client-supplied x-sso-* header is blanked before injection.
const MANAGED_SSO_HEADERS: [&str; 6] = [
    "x-sso-user",
    "x-sso-email",
    "x-sso-name",
    "x-sso-picture",
    "x-sso-given-name",
    "x-sso-family-name",
];

impl HttpContext for SsoGuard {
    fn on_http_request_headers(&mut self, _: usize, _: bool) -> Action {
        let full_path = self
            .get_property(vec!["request.path"])
            .and_then(|v| String::from_utf8(v).ok())
            .unwrap_or_default();

        // An empty AUTH_PREFIX would make the bypass prefix "/" and exempt every
        // path from the session check (fail open), so treat empty as unset.
        let auth_prefix = env::var("AUTH_PREFIX")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_AUTH_PREFIX.to_string());

        // The auth-app serves AUTH_PREFIX/** as an origin under single-domain
        // routing; gating it would redirect-loop the login flow.
        if is_auth_path(&full_path, &auth_prefix) {
            return Action::Continue;
        }

        let cookie_name =
            env::var("SESSION_COOKIE").unwrap_or_else(|_| DEFAULT_COOKIE.to_string());
        let chooser = env::var("LOGIN_PAGE_URL")
            .unwrap_or_else(|_| format!("{}/", auth_prefix));

        // SSO_VARIANT is REQUIRED and fail-closed, same rationale as
        // SSO_AUDIENCE below: a filter that doesn't know its own variant
        // can't know which alg to trust or whether to strip/inject anything,
        // so it refuses every session rather than guessing.
        let variant = match env::var("SSO_VARIANT").ok().as_deref().and_then(Variant::parse) {
            Some(v) => v,
            None => {
                return self.deny(
                    &full_path,
                    &chooser,
                    "SSO_VARIANT not configured or invalid — refusing all sessions (set SSO_VARIANT to gate-only, cookie, or header)",
                );
            }
        };

        let cookie_header = self.get_http_request_header("cookie").unwrap_or_default();
        let token = match extract_cookie(&cookie_header, &cookie_name) {
            Some(t) => t,
            None => return self.deny(&full_path, &chooser, "no session cookie"),
        };

        let claims = match verify_jwt(&token, variant) {
            Err(reason) => return self.deny(&full_path, &chooser, reason),
            Ok(c) => c,
        };

        // Audience is REQUIRED and fail-closed. A filter with no SSO_AUDIENCE set
        // cannot know which tokens are meant for it, so it refuses every session
        // rather than trusting any signed token. When set, the token's `aud` must
        // match. This binds each token to its deployment: distinct SSO_AUDIENCE
        // per app = isolated sessions; the SAME SSO_AUDIENCE on two apps = sessions
        // deliberately shared between them. It must match the auth-app's SSO_AUDIENCE.
        let expected_aud = env::var("SSO_AUDIENCE").unwrap_or_default();
        if expected_aud.is_empty() {
            return self.deny(
                &full_path,
                &chooser,
                "SSO_AUDIENCE not configured — refusing all sessions (set SSO_AUDIENCE to this deployment's audience; it must match the auth-app)",
            );
        }
        if !aud_matches(&claims.aud, &expected_aud) {
            return self.deny(&full_path, &chooser, "aud mismatch");
        }

        // Issuer is optional: validated only when SSO_ISSUER is configured. The
        // signing key already establishes issuer trust in this single-key model,
        // so this is a defense-in-depth / observability check, not a gate.
        if let Ok(expected) = env::var("SSO_ISSUER") {
            if !expected.is_empty() && claims.iss.as_deref() != Some(expected.as_str()) {
                return self.deny(&full_path, &chooser, "iss mismatch");
            }
        }

        // Observability: the session was accepted. Without this, a working filter
        // is silent and indistinguishable (in logs) from one that never ran.
        println!(
            "sso_guard: authorized — valid session (sub={}) for {full_path}",
            claims.sub.as_deref().unwrap_or("<none>")
        );

        // gate-only and header variants: strip the session cookie so origins
        // never see the raw JWT. Every variant: strip NEVER_FORWARD and our own
        // LEGACY_COOKIE.
        let strip = variant.strip_session_cookie();
        let checks = Cell::new(0);
        let ours = |value: &str| {
            checks.set(checks.get() + 1);
            checks.get() > MAX_LEGACY_CHECKS || verify_jwt(value, variant).is_ok()
        };
        if let Some(kept) = origin_cookies(&cookie_header, &cookie_name, strip, ours) {
            if kept.is_empty() {
                self.set_http_request_header("cookie", None);
            } else {
                self.set_http_request_header("cookie", Some(&kept));
            }
        }

        // Header variant: inject identity as x-sso-* request headers.
        //
        // The origin trusts x-sso-*, so a client must never smuggle its own copy
        // past the filter. put_user_header clears any client-supplied value and
        // injects only what the verified token yields.
        //
        // Propagation constraint (FastEdge CDN): the origin-fetch carries a
        // proxy-wasm request-header mutation only when the header already existed
        // in the client request (set replaces it) or when we add() a new line;
        // set() of a brand-new header is dropped before the origin. put_user_header
        // therefore chooses set vs add based on the header's original presence.
        //
        // Clear client-supplied x-sso-* headers in every variant, so an origin
        // trusting the prefix never sees a spoofed one (e.g. after switching a
        // deployment from header to gate-only). In the header variant the managed
        // set is skipped here because put_user_header overwrites or clears it.
        // Blanked, not removed — same origin contract as put_user_header's None case.
        let inject = variant.inject_user_header();
        for (name, _) in self.get_http_request_headers() {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("x-sso-")
                && !(inject && MANAGED_SSO_HEADERS.contains(&lower.as_str()))
            {
                self.set_http_request_header(&name, None);
            }
        }
        if inject {
            self.put_user_header("x-sso-user", claims.sub.as_deref());
            self.put_user_header("x-sso-email", claims.email.as_deref());
            self.put_user_header("x-sso-name", claims.name.as_deref());
            self.put_user_header("x-sso-picture", claims.picture.as_deref());
            self.put_user_header("x-sso-given-name", claims.given_name.as_deref());
            self.put_user_header("x-sso-family-name", claims.family_name.as_deref());
        }

        Action::Continue
    }

    // Runs when the origin answers, before the CDN stores the response. A cache
    // hit skips this hook and serves what was stored, so a per-user response must
    // not be stored at all. gate-only tells the origin nothing about the user, so
    // its responses stay cacheable; any other value, or none, does not.
    fn on_http_response_headers(&mut self, _: usize, _: bool) -> Action {
        let variant = env::var("SSO_VARIANT").ok();
        if variant.as_deref().and_then(Variant::parse) != Variant::parse("gate-only") {
            self.set_http_response_header("cache-control", Some("private, no-store"));
            // nginx ranks this above Cache-Control.
            self.set_http_response_header("x-accel-expires", None);
        }
        Action::Continue
    }
}

impl SsoGuard {
    // Inject (or clear) one managed x-sso-* request header so the verified value
    // reaches the origin under the FastEdge CDN's propagation rules:
    //   - value present, header already in request -> set  (replace in place)
    //   - value present, header absent             -> add  (create the only copy)
    //   - no value,      header already in request -> set None (clear client value)
    //   - no value,      header absent             -> nothing to do
    //
    // Presence is read once, before mutating, because the CDN keys propagation off
    // the header's ORIGINAL presence in the client request, not the filter's view:
    // set() of a brand-new header is silently dropped before the origin, whereas
    // set() of an existing header and add() both propagate. A client-supplied
    // header with no matching claim is blanked (set None) rather than truly
    // removed, so the origin MUST treat an empty x-sso-* as absent.
    fn put_user_header(&mut self, name: &str, value: Option<&str>) {
        // Claim values come from the IdP (a user's display name, etc.) and can
        // legally contain CR/LF once serde_json unescapes them. Writing those
        // bytes into a request header would split it and inject an extra header
        // line into the origin request. Strip control bytes before forwarding.
        let sanitized = value.map(sanitize_header_value);
        let present = self.get_http_request_header(name).is_some();
        match sanitized.as_deref() {
            Some(v) if present => self.set_http_request_header(name, Some(v)),
            Some(v) => self.add_http_request_header(name, v),
            None if present => self.set_http_request_header(name, None),
            None => {}
        }
    }

    fn deny(&mut self, full_path: &str, chooser: &str, reason: &str) -> Action {
        println!("sso_guard: redirect — {reason}");
        // Build the absolute return URL so a cross-domain login page (LOGIN_PAGE_URL
        // on a different host than the protected resource) can bounce the user back
        // to the ORIGINAL resource host, not the login host. The Host header is
        // client-controllable, but this value is only ever consumed as the auth-app's
        // `redirect=` param, which validateRedirect gates against SSO_ALLOWED_ORIGINS
        // before any use — an off-origin host is rejected and falls back to "/", so
        // the Host header cannot produce an open redirect here.
        let scheme = self
            .get_property(vec!["request.scheme"])
            .and_then(|v| String::from_utf8(v).ok())
            .unwrap_or_else(|| "https".to_string());
        let host = self
            .get_property(vec!["request.host"])
            .and_then(|v| String::from_utf8(v).ok())
            .unwrap_or_default();
        let original = format!("{scheme}://{host}{full_path}");
        let encoded = urlencoding::encode(&original);
        let sep = if chooser.contains('?') { "&" } else { "?" };
        let location = format!("{chooser}{sep}redirect={encoded}");
        self.send_http_response(302, vec![("location", &location)], Some(b""));
        Action::Pause
    }
}

/// Strip characters a downstream HTTP parser or log pipeline could treat as a
/// line break and use to forge a header line: all C0/C1 control chars (CR, LF,
/// NUL, DEL, and NEL/U+0085) plus the Unicode line/paragraph separators
/// (U+2028/U+2029). Other non-ASCII is kept, so international names and email
/// addresses in x-sso-* survive intact — restricting to printable ASCII would
/// corrupt legitimate identity values and is deliberately NOT done.
fn sanitize_header_value(v: &str) -> String {
    v.chars()
        .filter(|&c| !c.is_control() && c != '\u{2028}' && c != '\u{2029}')
        .collect()
}

fn is_auth_path(full_path: &str, auth_prefix: &str) -> bool {
    let path = full_path.split('?').next().unwrap_or(full_path);
    // Never bypass a path carrying traversal or encoded-separator sequences.
    // `/auth/%2e%2e%2fadmin` matches the prefix, but the CDN or origin may
    // normalise it to `/admin` — fall through to the session check instead.
    if has_suspicious_sequence(path) {
        return false;
    }
    path == auth_prefix || path.starts_with(&format!("{}/", auth_prefix))
}

/// Decide whether a path is too risky to exempt from the session check. We
/// exempt only plain, unencoded ASCII paths; anything else falls through to the
/// session check (fail closed). Because the guard fails closed, a character-class
/// predicate is enough to defeat normalisation differentials — overlong UTF-8
/// (`%c0%ae`), unicode dot/slash, NUL/control bytes, and multi-encoding — without
/// decoding the path. Legitimate auth routes (`/auth/login`, `/auth/callback`,
/// `/auth/.well-known/jwks.json`) are plain ASCII; the query string is split off
/// before this runs, so encoded `?redirect=` values are unaffected.
fn has_suspicious_sequence(path: &str) -> bool {
    !path.is_ascii()
        || path.bytes().any(|b| b < 0x20 || b == 0x7f) // NUL / control bytes / DEL
        || path.contains('%') // any percent-encoding
        || path.contains("..")
        || path.contains("//")
        || path.contains('\\')
}

/// The Cookie header the origin should get, or None when nothing has to change.
/// The configured session cookie is kept unless `strip_session`, even when it is
/// named like a NEVER_FORWARD entry. `ours` says whether a LEGACY_COOKIE value is
/// a session of this gate.
fn origin_cookies(
    header: &str,
    session: &str,
    strip_session: bool,
    ours: impl Fn(&str) -> bool,
) -> Option<String> {
    let dropped = |pair: &str| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name == session {
            strip_session
        } else {
            NEVER_FORWARD.contains(&name) || (name == LEGACY_COOKIE && ours(value))
        }
    };
    let pairs: Vec<&str> = header.split(';').map(str::trim).collect();
    let kept: Vec<&str> = pairs.iter().copied().filter(|p| !dropped(p)).collect();
    (kept.len() != pairs.len()).then(|| kept.join("; "))
}

fn extract_cookie(header: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=");
    let mut values = header
        .split(';')
        .filter_map(|pair| pair.trim().strip_prefix(needle.as_str()));
    // Exactly one: a sibling subdomain can add a second cookie of this name and
    // choose which arrives first, so neither is trusted.
    match (values.next(), values.next()) {
        (Some(value), None) => Some(value.to_string()),
        _ => None,
    }
}

struct JwtClaims {
    sub: Option<String>,
    iss: Option<String>,
    aud: Option<serde_json::Value>,
    email: Option<String>,
    name: Option<String>,
    picture: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
}

fn verify_jwt(token: &str, variant: Variant) -> Result<JwtClaims, &'static str> {
    let dot1 = token.find('.').ok_or("malformed token")?;
    let after_header = &token[dot1 + 1..];
    let dot2 = after_header.find('.').ok_or("malformed token")?;
    let header_b64 = &token[..dot1];
    let payload_b64 = &after_header[..dot2];
    let sig_b64 = &after_header[dot2 + 1..];
    let message = &token[..dot1 + 1 + dot2];

    let header_bytes =
        URL_SAFE_NO_PAD.decode(header_b64).map_err(|_| "bad header encoding")?;
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|_| "bad header JSON")?;
    let alg = header["alg"].as_str().unwrap_or_default();

    // The accepted algorithm is pinned per variant (Variant::expected_alg), so
    // a token can never select its own verification path. cookie ⇒ ES256-only
    // (the origin holds only a public key); gate-only/header ⇒ HS256-only.
    let expected_alg = variant.expected_alg();
    if alg != expected_alg {
        println!(
            "sso_guard: token alg '{alg}' rejected — this filter accepts only {expected_alg} for SSO_VARIANT={expected_alg}; if the auth-app signs with a different alg, check SSO_VARIANT matches on both apps"
        );
        return Err("unexpected alg");
    }

    let sig_bytes =
        URL_SAFE_NO_PAD.decode(sig_b64).map_err(|_| "bad signature encoding")?;

    match variant {
        Variant::GateOnly | Variant::Header => {
            let secret = secret::get("SESSION_SECRET")
                .ok()
                .flatten()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            if secret.is_empty() {
                println!("sso_guard: SESSION_SECRET missing");
                return Err("missing session secret");
            }
            if !secret_is_strong(&secret) {
                println!(
                    "sso_guard: SESSION_SECRET is under {MIN_SECRET_BYTES} bytes or still the example placeholder — refusing all sessions (rotate it on the auth-app and this filter)"
                );
                return Err("session secret too weak");
            }
            verify_hs256(message, &sig_bytes, &secret)?;
        }
        Variant::Cookie => {
            let jwk_json = match env::var("SESSION_PUBLIC_JWK") {
                Err(_) => {
                    println!(
                        "sso_guard: SESSION_PUBLIC_JWK env var is not set — add it to the CDN filter environment variables"
                    );
                    return Err("SESSION_PUBLIC_JWK not configured");
                }
                Ok(v) if v.is_empty() => {
                    println!(
                        "sso_guard: SESSION_PUBLIC_JWK env var is empty — ES256 verification impossible"
                    );
                    return Err("SESSION_PUBLIC_JWK is empty");
                }
                Ok(v) => v,
            };
            if let Err(e) = verify_es256(message, &sig_bytes, &jwk_json) {
                println!("sso_guard: ES256 verification failed: {e}");
                return Err(e);
            }
        }
    }

    let payload_bytes =
        URL_SAFE_NO_PAD.decode(payload_b64).map_err(|_| "bad payload encoding")?;
    let payload: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| "bad payload JSON")?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    check_claims(&payload, now)
}

fn num(v: &serde_json::Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_f64().map(|f| f as u64))
}

/// Claim checks on a payload whose signature already verified. Claims the
/// auth-app always sets are required, so a validly signed token that is not one
/// of its sessions cannot pass.
fn check_claims(payload: &serde_json::Value, now: u64) -> Result<JwtClaims, &'static str> {
    let exp = num(&payload["exp"]).ok_or("missing exp claim")?;
    if exp <= now {
        return Err("token expired");
    }

    // nbf is optional; when present, reject a token that is not valid yet.
    if let Some(nbf) = num(&payload["nbf"]) {
        if now < nbf {
            return Err("token not yet valid");
        }
    }

    // iat is required (the auth-app always sets it). A token stamped in the
    // future beyond the clock-skew allowance is a clock fault or a forgery: fail
    // closed rather than honour it.
    let iat = num(&payload["iat"]).ok_or("missing iat claim")?;
    if iat > now + CLOCK_SKEW_SECS {
        return Err("token issued in the future");
    }

    // A session is for a named user.
    let sub = payload["sub"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("missing sub claim")?;

    Ok(JwtClaims {
        sub: Some(sub.to_owned()),
        iss: payload["iss"].as_str().map(str::to_owned),
        aud: payload.get("aud").cloned(),
        email: payload["email"].as_str().map(str::to_owned),
        name: payload["name"].as_str().map(str::to_owned),
        picture: payload["picture"].as_str().map(str::to_owned),
        given_name: payload["given_name"].as_str().map(str::to_owned),
        family_name: payload["family_name"].as_str().map(str::to_owned),
    })
}

/// An HS256 secret shorter than this can be brute-forced offline from one token;
/// the `.env.example` placeholder is refused too.
const MIN_SECRET_BYTES: usize = 32;
fn secret_is_strong(secret: &str) -> bool {
    secret.len() >= MIN_SECRET_BYTES && !secret.starts_with("change-me")
}

fn verify_hs256(message: &str, sig_bytes: &[u8], secret: &str) -> Result<(), &'static str> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| "bad key length")?;
    mac.update(message.as_bytes());
    mac.verify_slice(sig_bytes).map_err(|_| "invalid signature")
}

fn verify_es256(message: &str, sig_bytes: &[u8], jwk_json: &str) -> Result<(), &'static str> {
    let jwk: serde_json::Value =
        serde_json::from_str(jwk_json).map_err(|_| "bad public key JSON")?;

    let x_b64 = jwk["x"].as_str().ok_or("missing x in JWK")?;
    let y_b64 = jwk["y"].as_str().ok_or("missing y in JWK")?;

    let x_bytes = URL_SAFE_NO_PAD.decode(x_b64).map_err(|_| "bad x encoding")?;
    let y_bytes = URL_SAFE_NO_PAD.decode(y_b64).map_err(|_| "bad y encoding")?;

    // Uncompressed SEC1 point: 0x04 || x (32 bytes) || y (32 bytes)
    let mut point_bytes = Vec::with_capacity(65);
    point_bytes.push(0x04u8);
    point_bytes.extend_from_slice(&x_bytes);
    point_bytes.extend_from_slice(&y_bytes);

    let encoded_point =
        p256::EncodedPoint::from_bytes(&point_bytes).map_err(|_| "invalid EC point")?;
    let verifying_key = p256::ecdsa::VerifyingKey::from_encoded_point(&encoded_point)
        .map_err(|_| "invalid public key")?;

    // JWT ES256 signature is IEEE P1363 (r‖s, 64 bytes for P-256)
    let signature = p256::ecdsa::Signature::try_from(sig_bytes.as_ref())
        .map_err(|_| "invalid signature format")?;

    verifying_key
        .verify(message.as_bytes(), &signature)
        .map_err(|_| "invalid signature")
}

fn aud_matches(aud: &Option<serde_json::Value>, expected: &str) -> bool {
    match aud {
        None => false,
        Some(serde_json::Value::String(s)) => s == expected,
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().any(|v| v.as_str() == Some(expected))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn ok_claims() -> serde_json::Value {
        json!({"sub":"u1","iat":NOW-10,"exp":NOW+3600,"aud":"a"})
    }

    #[test]
    fn claims_accept_a_session_the_auth_app_issues() {
        let c = check_claims(&ok_claims(), NOW).unwrap();
        assert_eq!(c.sub.as_deref(), Some("u1"));
    }

    #[test]
    fn claims_require_numeric_iat() {
        let mut c = ok_claims();
        c.as_object_mut().unwrap().remove("iat");
        assert_eq!(check_claims(&c, NOW).err(), Some("missing iat claim"));
        c["iat"] = json!("yesterday");
        assert_eq!(check_claims(&c, NOW).err(), Some("missing iat claim"));
    }

    #[test]
    fn claims_still_reject_a_future_iat() {
        let mut c = ok_claims();
        c["iat"] = json!(NOW + 3600);
        assert_eq!(check_claims(&c, NOW).err(), Some("token issued in the future"));
    }

    #[test]
    fn claims_require_a_non_empty_subject() {
        for bad in [json!(null), json!(""), json!(7)] {
            let mut c = ok_claims();
            c["sub"] = bad;
            assert_eq!(check_claims(&c, NOW).err(), Some("missing sub claim"));
        }
        let mut c = ok_claims();
        c.as_object_mut().unwrap().remove("sub");
        assert_eq!(check_claims(&c, NOW).err(), Some("missing sub claim"));
    }

    #[test]
    fn claims_keep_exp_and_nbf_checks() {
        let mut c = ok_claims();
        c["exp"] = json!(NOW - 1);
        assert_eq!(check_claims(&c, NOW).err(), Some("token expired"));
        let mut c = ok_claims();
        c.as_object_mut().unwrap().remove("exp");
        assert_eq!(check_claims(&c, NOW).err(), Some("missing exp claim"));
        let mut c = ok_claims();
        c["nbf"] = json!(NOW + 100);
        assert_eq!(check_claims(&c, NOW).err(), Some("token not yet valid"));
    }

    #[test]
    fn del_is_a_suspicious_path_byte() {
        assert!(has_suspicious_sequence("/auth/\x7f"));
        assert!(has_suspicious_sequence("/auth/x\x7f../admin"));
        assert!(!has_suspicious_sequence("/auth/login/google"));
        assert!(!is_auth_path("/auth/\x7f", "/auth"));
        assert!(is_auth_path("/auth/login", "/auth"));
    }

    // The shared traversal corpus (copied, not imported: templates share no code).
    // Every path must be gated, never exempted as an auth path.
    #[test]
    fn traversal_corpus_is_never_exempted() {
        let corpus = [
            "/auth/..%2fadmin", "/auth/%2e%2e%2fadmin", "/auth/%2e%2e%2f%61dmin",
            "/auth/%2e%2e%2fadmin%3fx=1", "/auth/.%2e%2fadmin", "/auth/%252e%252e%252fadmin",
            "/auth/..%5cadmin", "/auth//admin", "/auth/../admin", "/auth/..;/admin",
            "/auth/%c0%ae%c0%ae%c0%afadmin", "/auth/%2E%2E%2Fadmin", "/auth/..%00admin",
            "/auth/%e2%88%95admin",
        ];
        for prefix in ["/auth", "/sso"] {
            for path in corpus {
                let under = path.replacen("/auth/", &format!("{prefix}/"), 1);
                assert!(!is_auth_path(&under, prefix), "corpus path exempted: {under}");
            }
        }
    }

    #[test]
    fn short_secrets_are_refused() {
        assert!(!secret_is_strong(""));
        assert!(!secret_is_strong(&"k".repeat(31)));
        assert!(secret_is_strong(&"k".repeat(32)));
        assert!(!secret_is_strong("change-me-to-a-long-random-string"));
    }
}

#[cfg(test)]
mod cookie_duplicate_tests {
    use super::extract_cookie;

    #[test]
    fn a_cookie_sent_twice_is_refused() {
        // A sibling subdomain can add a second one; which comes first is its choice.
        assert_eq!(extract_cookie("__Host-sso_session=planted; __Host-sso_session=real", "__Host-sso_session"), None);
        assert_eq!(extract_cookie("a=1; __Host-sso_session=real", "__Host-sso_session").as_deref(), Some("real"));
    }
}

#[cfg(test)]
mod origin_cookie_tests {
    use super::origin_cookies;

    #[test]
    fn pending_login_and_legacy_cookies_never_reach_the_origin() {
        let h = "a=1; __Host-gg_oauth_state=s; __Host-saml_req=r; sso_session=ours; __Host-sso_session=t";
        assert_eq!(origin_cookies(h, "__Host-sso_session", true, |v| v == "ours").as_deref(), Some("a=1"));
        assert_eq!(
            origin_cookies(h, "__Host-sso_session", false, |v| v == "ours").as_deref(),
            Some("a=1; __Host-sso_session=t")
        );
    }

    #[test]
    fn a_configured_cookie_with_the_old_name_is_still_forwarded() {
        assert_eq!(origin_cookies("sso_session=t", "sso_session", false, |v| v == "ours"), None);
    }
}
