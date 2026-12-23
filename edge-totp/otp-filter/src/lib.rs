use std::cell::Cell;
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fastedge::proxywasm::secret;
use hmac::{Hmac, Mac};
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use sha2::Sha256;

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(OtpGuardRoot) });
}}

pub struct OtpGuardRoot;

impl Context for OtpGuardRoot {}

impl RootContext for OtpGuardRoot {
    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }

    fn create_http_context(&self, _: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(OtpGuard))
    }
}

struct OtpGuard;

impl Context for OtpGuard {}

const DEFAULT_COOKIE: &str = "__Host-mfa_session";
const DEFAULT_AUTH_PREFIX: &str = "/auth/totp";
const EXPECTED_ALG: &str = "HS256";
// Cookie otp-app uses for a pending self-service enrolment (holds the seed).
const ENROLL_COOKIE: &str = "totp_enroll";
// The previous default session cookie: browsers keep it after an upgrade while its
// token is still valid. An origin may use this name for a cookie of its own, so it
// is dropped only when the value verifies as one of this gate's sessions.
const LEGACY_COOKIE: &str = "mfa_session";
// A request can repeat the old cookie name many times; only this many values are
// verified, and any further ones are dropped unread.
const MAX_LEGACY_CHECKS: u32 = 4;
// An HS256 key shorter than this can be brute-forced offline from one token.
const MIN_KEY_BYTES: usize = 32;
// The .env.example placeholder starts with this; it is public, so a key that still
// has it is as good as no key. otp-app refuses it too (same rule on both sides).
const PLACEHOLDER_PREFIX: &str = "change-me";
// Forward clock-skew tolerance for the iat check. A token we sign should never
// carry an issued-at in the future; allow a small skew between otp-app and the
// edge before treating a future iat as a fault and failing closed.
const CLOCK_SKEW_SECS: u64 = 60;

impl HttpContext for OtpGuard {
    fn on_http_request_headers(&mut self, _: usize, _: bool) -> Action {
        let full_path = self
            .get_property(vec!["request.path"])
            .and_then(|v| String::from_utf8(v).ok())
            .unwrap_or_default();

        // An empty AUTH_PREFIX would make the bypass prefix "/" and exempt every
        // path from the OTP check (fail open), so treat empty as unset.
        let auth_prefix = env::var("AUTH_PREFIX")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_AUTH_PREFIX.to_string());

        // Bypass the totp-app paths (challenge, verify, enroll, JWKS) and /health.
        // Gating these would redirect-loop the TOTP flow.
        let cookie_name = env::var("MFA_SESSION_COOKIE")
            .unwrap_or_else(|_| DEFAULT_COOKIE.to_string());
        if is_bypass_path(&full_path, &auth_prefix) {
            // otp-app's own routes need totp_enroll. Every other bypassed path
            // (/health, the bare prefix) can reach the customer origin, which must
            // not see the session or the pending-enrolment cookie.
            if !is_app_route(&full_path, &auth_prefix) {
                self.strip_gate_cookies(&cookie_name);
            }
            return Action::Continue;
        }
        let login_url = env::var("MFA_LOGIN_URL").unwrap_or_default();

        let cookie_header = self.get_http_request_header("cookie").unwrap_or_default();
        let token = match extract_cookie(&cookie_header, &cookie_name) {
            Some(t) => t,
            None => {
                let reason = format!("no {cookie_name} cookie");
                return self.deny(&full_path, &login_url, &reason);
            }
        };

        let claims = match verify_jwt(&token) {
            Err(reason) => return self.deny(&full_path, &login_url, reason),
            Ok(c) => c,
        };

        // MFA_AUDIENCE is required. Fail-closed if not configured — a filter
        // with no audience set cannot know which tokens belong to it, so it refuses
        // every session rather than trusting any signed token indiscriminately.
        let expected_aud = env::var("MFA_AUDIENCE").unwrap_or_default();
        if expected_aud.is_empty() {
            return self.deny(
                &full_path,
                &login_url,
                "MFA_AUDIENCE not configured — refusing all sessions (set MFA_AUDIENCE to match otp-app's MFA_AUDIENCE)",
            );
        }
        if !aud_matches(&claims.aud, &expected_aud) {
            return self.deny(&full_path, &login_url, "aud mismatch");
        }

        // MFA_ISSUER is optional — validated only when set.
        if let Ok(expected) = env::var("MFA_ISSUER") {
            if !expected.is_empty() && claims.iss.as_deref() != Some(expected.as_str()) {
                return self.deny(&full_path, &login_url, "iss mismatch");
            }
        }

        println!(
            "otp_guard: authorized — valid {cookie_name} (sub={}) for {full_path}",
            claims.sub.as_deref().unwrap_or("<none>")
        );

        // Strip the session cookie so the origin never sees the raw token, and the
        // pending-enrolment cookie (it carries an unconfirmed seed and is only
        // meaningful to the auth prefix, which never reaches this point).
        self.strip_gate_cookies(&cookie_name);

        Action::Continue
    }

    // Runs when the origin answers, before the CDN stores the response. A cache
    // hit skips this hook and serves what was stored, so a response behind the
    // gate must not be stored at all: it may belong to one signed-in user.
    fn on_http_response_headers(&mut self, _: usize, _: bool) -> Action {
        self.set_http_response_header("cache-control", Some("private, no-store"));
        // nginx ranks this above Cache-Control.
        self.set_http_response_header("x-accel-expires", None);
        Action::Continue
    }
}

impl OtpGuard {
    /// Remove the session cookie, the pending-enrolment cookie and our own
    /// LEGACY_COOKIE from the request.
    fn strip_gate_cookies(&mut self, cookie_name: &str) {
        let Some(header) = self.get_http_request_header("cookie") else { return };
        let checks = Cell::new(0);
        let ours = |value: &str| {
            checks.set(checks.get() + 1);
            checks.get() > MAX_LEGACY_CHECKS || verify_jwt(value).is_ok()
        };
        match strip_cookies(&header, &[cookie_name, ENROLL_COOKIE], ours) {
            Some(stripped) => self.set_http_request_header("cookie", Some(&stripped)),
            None => self.set_http_request_header("cookie", None),
        }
    }

    fn deny(&mut self, full_path: &str, login_url: &str, reason: &str) -> Action {
        println!("otp_guard: denied — {reason}");
        if login_url.is_empty() {
            // No redirect configured: fail-closed with 401.
            self.send_http_response(
                401,
                vec![("content-type", "text/plain")],
                Some(b"MFA required"),
            );
            return Action::Pause;
        }
        // Encode the return target as the *relative* request path only.
        // Building it from request.scheme/request.host would fold an
        // attacker-controllable Host header into the redirect= value, which a
        // login page that bounces back to `redirect` could turn into an open
        // redirect. A relative path is inherently same-origin and matches the
        // app's own same-host redirect policy (validateRedirect).
        let encoded = urlencoding::encode(full_path);
        let sep = if login_url.contains('?') { "&" } else { "?" };
        let location = format!("{login_url}{sep}redirect={encoded}");
        self.send_http_response(302, vec![("location", &location)], Some(b""));
        Action::Pause
    }
}

fn is_bypass_path(full_path: &str, auth_prefix: &str) -> bool {
    let path = full_path.split('?').next().unwrap_or(full_path);
    // Never bypass a path that carries traversal or encoded-separator
    // sequences. `/auth/totp/../admin` matches the prefix below but the origin
    // may normalise it back to `/admin`, slipping a protected resource past the
    // gate. If the path looks abnormal, fall through to the cookie check so it
    // is gated rather than waved through.
    if has_suspicious_sequence(path) {
        return false;
    }
    path == "/health"
        || path == auth_prefix
        || path.starts_with(&format!("{auth_prefix}/"))
}

/// A bypassed path that otp-app serves (`AUTH_PREFIX/...`), as opposed to /health or
/// the bare prefix, which go to the customer origin. Call after `is_bypass_path`.
fn is_app_route(full_path: &str, auth_prefix: &str) -> bool {
    let path = full_path.split('?').next().unwrap_or(full_path);
    path.starts_with(&format!("{auth_prefix}/"))
}

/// Decide whether a path is too risky to exempt from the OTP check. We exempt
/// only plain, unencoded ASCII paths; anything else falls through to the check
/// (fail closed). Because the guard fails closed, a character-class predicate is
/// enough to defeat normalisation differentials — overlong UTF-8 (`%c0%ae`),
/// unicode dot/slash, NUL/control bytes, and multi-encoding — without decoding
/// the path. Legitimate bypass paths (`/health`, `AUTH_PREFIX/...`) are plain
/// ASCII; the query string is split off before this runs.
fn has_suspicious_sequence(path: &str) -> bool {
    !path.is_ascii()
        || path.bytes().any(|b| b < 0x20 || b == 0x7f) // NUL / control bytes / DEL
        || path.contains('%') // any percent-encoding
        || path.contains("..")
        || path.contains("//")
        || path.contains('\\')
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

/// Remove every cookie whose name is in `names`. Returns the remaining header,
/// or None when nothing is left. Exact-name match only (`name=`), so look-alike
/// names are untouched. A LEGACY_COOKIE goes too when `ours` accepts its value.
fn strip_cookies(header: &str, names: &[&str], ours: impl Fn(&str) -> bool) -> Option<String> {
    let kept: Vec<&str> = header
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .filter(|p| !names.iter().any(|n| p.starts_with(&format!("{n}="))))
        .filter(|p| !p.split_once('=').is_some_and(|(n, v)| n == LEGACY_COOKIE && ours(v)))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join("; "))
    }
}

fn key_is_strong(key: &str) -> bool {
    key.len() >= MIN_KEY_BYTES && !key.starts_with(PLACEHOLDER_PREFIX)
}

struct JwtClaims {
    sub: Option<String>,
    iss: Option<String>,
    aud: Option<serde_json::Value>,
}

fn verify_jwt(token: &str) -> Result<JwtClaims, &'static str> {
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

    // Alg is pinned to HS256 at compile time — token cannot select its own
    // verification path.
    if alg != EXPECTED_ALG {
        println!(
            "otp_guard: token alg '{alg}' rejected — filter accepts only {EXPECTED_ALG}"
        );
        return Err("unexpected alg");
    }

    let sig_bytes =
        URL_SAFE_NO_PAD.decode(sig_b64).map_err(|_| "bad signature encoding")?;

    let key_bytes = secret::get("MFA_SESSION_KEY")
        .ok()
        .flatten()
        .unwrap_or_default();
    let key = String::from_utf8(key_bytes).unwrap_or_default();
    if key.is_empty() {
        println!("otp_guard: MFA_SESSION_KEY not configured");
        return Err("missing session key");
    }
    if !key_is_strong(&key) {
        println!("otp_guard: MFA_SESSION_KEY is shorter than {MIN_KEY_BYTES} bytes or still the placeholder");
        return Err("session key too short");
    }
    verify_hs256(message, &sig_bytes, &key)?;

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

/// Claim checks on a payload whose signature already verified. Every claim the
/// app always sets is required here, so a validly signed token of some other
/// kind (same key reused, a hand-built token) cannot pass as an OTP session.
fn check_claims(payload: &serde_json::Value, now: u64) -> Result<JwtClaims, &'static str> {
    let exp = num(&payload["exp"]).ok_or("missing exp claim")?;
    if exp <= now {
        return Err("token expired");
    }

    // Honour nbf when present — a token must not be accepted before it becomes
    // valid. The claim itself is optional.
    if let Some(nbf) = num(&payload["nbf"]) {
        if now < nbf {
            return Err("token not yet valid");
        }
    }

    // iat is required (the app always sets it). A token stamped in the future
    // beyond the clock-skew allowance is a clock fault or a forgery: fail closed.
    let iat = num(&payload["iat"]).ok_or("missing iat claim")?;
    if iat > now + CLOCK_SKEW_SECS {
        return Err("token issued in the future");
    }

    // The session is for a named user who passed the OTP step.
    let sub = payload["sub"].as_str().filter(|s| !s.is_empty()).ok_or("missing sub claim")?;
    let has_otp = payload["amr"]
        .as_array()
        .map_or(false, |a| a.iter().any(|v| v.as_str() == Some("otp")));
    if !has_otp {
        return Err("amr does not include otp");
    }

    Ok(JwtClaims {
        sub: Some(sub.to_owned()),
        iss: payload["iss"].as_str().map(str::to_owned),
        aud: payload.get("aud").cloned(),
    })
}

fn verify_hs256(message: &str, sig_bytes: &[u8], secret: &str) -> Result<(), &'static str> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| "bad key length")?;
    mac.update(message.as_bytes());
    mac.verify_slice(sig_bytes).map_err(|_| "invalid signature")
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
        json!({"sub":"u1","amr":["otp"],"iat":NOW-10,"exp":NOW+3600,"aud":"a"})
    }

    #[test]
    fn claims_accept_a_session_the_app_issues() {
        assert!(check_claims(&ok_claims(), NOW).is_ok());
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
    fn claims_require_a_subject() {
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
    fn claims_require_amr_otp() {
        for bad in [json!(null), json!([]), json!(["pwd"]), json!("otp"), json!({"otp":1})] {
            let mut c = ok_claims();
            c["amr"] = bad;
            assert_eq!(check_claims(&c, NOW).err(), Some("amr does not include otp"));
        }
        let mut c = ok_claims();
        c["amr"] = json!(["pwd", "otp"]);
        assert!(check_claims(&c, NOW).is_ok());
    }

    #[test]
    fn claims_keep_exp_and_nbf_checks() {
        let mut c = ok_claims();
        c["exp"] = json!(NOW - 1);
        assert_eq!(check_claims(&c, NOW).err(), Some("token expired"));
        let mut c = ok_claims();
        c["nbf"] = json!(NOW + 100);
        assert_eq!(check_claims(&c, NOW).err(), Some("token not yet valid"));
    }

    #[test]
    fn del_is_a_suspicious_path_byte() {
        assert!(has_suspicious_sequence("/auth/totp/\x7f"));
        assert!(has_suspicious_sequence("/auth/totp/x\x7f../admin"));
        assert!(!has_suspicious_sequence("/auth/totp/challenge"));
        assert!(!is_bypass_path("/auth/totp/\x7f", "/auth/totp"));
    }

    // The shared traversal corpus (copied, not imported: templates share no code).
    // Every path must be gated, never exempted as an auth path.
    #[test]
    fn traversal_corpus_is_never_bypassed() {
        let corpus = [
            "/auth/..%2fadmin", "/auth/%2e%2e%2fadmin", "/auth/%2e%2e%2f%61dmin",
            "/auth/%2e%2e%2fadmin%3fx=1", "/auth/.%2e%2fadmin", "/auth/%252e%252e%252fadmin",
            "/auth/..%5cadmin", "/auth//admin", "/auth/../admin", "/auth/..;/admin",
            "/auth/%c0%ae%c0%ae%c0%afadmin", "/auth/%2E%2E%2Fadmin", "/auth/..%00admin",
            "/auth/%e2%88%95admin",
        ];
        for prefix in ["/auth", "/auth/totp"] {
            for path in corpus {
                assert!(!is_bypass_path(path, prefix), "corpus path bypassed: {path} (prefix {prefix})");
                // The same sequences below the real prefix.
                let under = path.replacen("/auth/", &format!("{prefix}/"), 1);
                assert!(!is_bypass_path(&under, prefix), "corpus path bypassed: {under}");
            }
        }
    }

    #[test]
    fn strip_removes_session_and_enroll_cookies_only() {
        let h = "theme=dark; __Host-mfa_session=abc; totp_enroll=xyz; sid=1";
        assert_eq!(strip_cookies(h, &["__Host-mfa_session", "totp_enroll"], |_| false).as_deref(), Some("theme=dark; sid=1"));
    }

    #[test]
    fn strip_removes_every_copy_and_reports_empty() {
        let h = "__Host-mfa_session=a; __Host-mfa_session=b; totp_enroll=c";
        assert_eq!(strip_cookies(h, &["__Host-mfa_session", "totp_enroll"], |_| false), None);
    }

    #[test]
    fn strip_does_not_touch_look_alike_names() {
        let h = "mfa_session_old=1; xtotp_enroll=2; totp_enroll_x=3";
        assert_eq!(strip_cookies(h, &["__Host-mfa_session", "totp_enroll"], |_| false).as_deref(), Some(h));
    }

    #[test]
    fn strip_takes_the_legacy_cookie_only_when_it_is_ours() {
        let h = "mfa_session=ours; mfa_session=origin; a=1";
        assert_eq!(strip_cookies(h, &[], |v| v == "ours").as_deref(), Some("mfa_session=origin; a=1"));
    }

    #[test]
    fn short_keys_are_refused() {
        assert!(!key_is_strong(""));
        assert!(!key_is_strong(&"k".repeat(31)));
        assert!(key_is_strong(&"k".repeat(32)));
    }

    #[test]
    fn the_example_placeholder_is_refused() {
        // 33 bytes: long enough, but public.
        assert!(!key_is_strong("change-me-to-a-long-random-string"));
        assert!(!key_is_strong(&format!("change-me{}", "x".repeat(40))));
        assert!(key_is_strong("a-real-key-that-is-long-enough-to-pass-1234"));
    }

    #[test]
    fn only_paths_under_the_prefix_are_app_routes() {
        assert!(is_app_route("/auth/totp/challenge?t=1", "/auth/totp"));
        assert!(!is_app_route("/health", "/auth/totp"));
        assert!(!is_app_route("/auth/totp", "/auth/totp"));
        assert!(!is_app_route("/auth/totpx", "/auth/totp"));
    }
}

#[cfg(test)]
mod cookie_duplicate_tests {
    use super::extract_cookie;

    #[test]
    fn a_cookie_sent_twice_is_refused() {
        // A sibling subdomain can add a second one; which comes first is its choice.
        assert_eq!(extract_cookie("__Host-mfa_session=planted; __Host-mfa_session=real", "__Host-mfa_session"), None);
        assert_eq!(extract_cookie("a=1; __Host-mfa_session=real", "__Host-mfa_session").as_deref(), Some("real"));
    }
}
