//! Browser challenge: a proof-of-work page that ordinary browsers solve in
//! about a second and that costs scripted clients CPU per attempt. A solved
//! challenge earns a signed clearance cookie bound to the site it was solved
//! on, the client's network (IPv4 /24, IPv6 /64) and User-Agent.
//!
//! Stateless: tokens and cookies carry their expiry and an HMAC. The key is
//! kept in the state directory, so clearances survive restarts.

use std::net::IpAddr;
use std::path::Path;

use aws_lc_rs::hmac;
use serde::Deserialize;
use wafi_common::sha256::Sha256;

/// Where solutions are posted (handled by the gateway on every host).
pub const PATH: &str = "/.wafi/challenge";
pub const COOKIE: &str = "wafi_clearance";
const TOKEN_TTL: u64 = 300;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChallengeConfig {
    /// Leading zero bits required of SHA-256(token + nonce); each extra bit
    /// doubles the work (16: ~65k hashes, well under a second).
    #[serde(default = "default_difficulty")]
    pub difficulty: u8,
    /// How long a clearance lasts.
    #[serde(default = "default_ttl")]
    pub ttl_secs: u64,
    /// The most bits asked of a client with a reputation score (needs
    /// `[reputation]`); unset, every client is asked `difficulty`.
    pub max_difficulty: Option<u8>,
    /// Reputation points for each bit over `difficulty`.
    #[serde(default = "default_score_per_bit")]
    pub score_per_bit: u32,
}

impl ChallengeConfig {
    pub(crate) fn validate(&self, reputation: bool) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=24).contains(&self.difficulty),
            "challenge.difficulty must be 1-24"
        );
        anyhow::ensure!(
            self.ttl_secs >= 60,
            "challenge.ttl_secs must be at least 60"
        );
        anyhow::ensure!(
            (1..=1000).contains(&self.score_per_bit),
            "challenge.score_per_bit must be 1-1000"
        );
        if let Some(max) = self.max_difficulty {
            anyhow::ensure!(
                (self.difficulty..=24).contains(&max),
                "challenge.max_difficulty must be from difficulty to 24"
            );
            anyhow::ensure!(reputation, "challenge.max_difficulty needs [reputation]");
        }
        Ok(())
    }

    /// The bits asked of a client with this reputation score.
    pub fn difficulty_for(&self, score: f64) -> u8 {
        let span = self
            .max_difficulty
            .map_or(0, |max| max.saturating_sub(self.difficulty));
        // The ladder's tolerance, so a score just reached counts although it
        // has begun to decay. `as` saturates.
        let extra = ((score + 0.01) / f64::from(self.score_per_bit.max(1))) as u8;
        self.difficulty + extra.min(span)
    }
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            difficulty: default_difficulty(),
            ttl_secs: default_ttl(),
            max_difficulty: None,
            score_per_bit: default_score_per_bit(),
        }
    }
}

fn default_difficulty() -> u8 {
    16
}
fn default_ttl() -> u64 {
    3_600
}
fn default_score_per_bit() -> u32 {
    5
}

pub struct Challenger {
    key: hmac::Key,
}

/// Whom a token or clearance is for. The site, which may hold any character,
/// comes last.
fn binding(site: &str, ip: IpAddr, user_agent: &str) -> String {
    let network = match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}", s[0], s[1], s[2], s[3])
        }
    };
    let ua = wafi_common::hex::encode(&Sha256::digest(user_agent.as_bytes())[..8]);
    format!("{network}|{ua}|{site}")
}

/// Leading zero bits of SHA-256(text).
pub fn work(text: &str) -> u32 {
    let digest = Sha256::digest(text.as_bytes());
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]).leading_zeros()
}

/// A 32-byte secret kept in `dir/<name>` (hex, mode 0600), made on first
/// use; a fresh one without a directory.
pub(crate) fn state_key(dir: Option<&Path>, name: &str) -> anyhow::Result<[u8; 32]> {
    let mut secret = [0u8; 32];
    if let Some(dir) = dir {
        let path = dir.join(name);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let bytes = wafi_common::hex::decode(text.trim())?;
                anyhow::ensure!(
                    bytes.len() == 32,
                    "{} is not a 32-byte hex key",
                    path.display()
                );
                secret.copy_from_slice(&bytes);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("{e}"))?;
                wafi_common::util::atomic_write(
                    &path,
                    wafi_common::hex::encode(secret).as_bytes(),
                    0o600,
                )?;
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    Ok(secret)
}

impl Challenger {
    /// Key from `dir/challenge.key`, created on first use; an ephemeral key
    /// without a state directory.
    pub fn open(dir: Option<&Path>) -> anyhow::Result<Self> {
        let secret = state_key(dir, "challenge.key")?;
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
        })
    }

    fn sign(&self, message: &str) -> String {
        wafi_common::hex::encode(&hmac::sign(&self.key, message.as_bytes()).as_ref()[..16])
    }

    fn check(&self, message: &str, signature: &str) -> bool {
        let expected = self.sign(message);
        aws_lc_rs::constant_time::verify_slices_are_equal(expected.as_bytes(), signature.as_bytes())
            .is_ok()
    }

    pub fn issue(
        &self,
        site: &str,
        ip: IpAddr,
        user_agent: &str,
        difficulty: u8,
        now: u64,
    ) -> String {
        let expires = now + TOKEN_TTL;
        let seed = format!("{:016x}", wafi_common::rand::u64(..));
        let sig = self.sign(&format!(
            "c|{expires}|{seed}|{difficulty}|{}",
            binding(site, ip, user_agent)
        ));
        format!("{expires}.{seed}.{difficulty}.{sig}")
    }

    /// A valid, unexpired token for this client whose nonce does the work.
    pub fn verify_solution(
        &self,
        token: &str,
        nonce: &str,
        site: &str,
        ip: IpAddr,
        user_agent: &str,
        now: u64,
    ) -> bool {
        let parts: Vec<&str> = token.split('.').collect();
        let [expires, seed, difficulty, sig] = parts[..] else {
            return false;
        };
        let (Ok(expires_at), Ok(bits)) = (expires.parse::<u64>(), difficulty.parse::<u32>()) else {
            return false;
        };
        nonce.len() <= 20
            && nonce.bytes().all(|b| b.is_ascii_digit())
            && now <= expires_at
            && self.check(
                &format!(
                    "c|{expires}|{seed}|{difficulty}|{}",
                    binding(site, ip, user_agent)
                ),
                sig,
            )
            && work(&format!("{token}{nonce}")) >= bits
    }

    pub fn clearance(
        &self,
        site: &str,
        ip: IpAddr,
        user_agent: &str,
        ttl: u64,
        now: u64,
    ) -> String {
        let expires = now + ttl;
        format!(
            "{expires}.{}",
            self.sign(&format!("k|{expires}|{}", binding(site, ip, user_agent)))
        )
    }

    pub fn cleared(
        &self,
        cookie: &str,
        site: &str,
        ip: IpAddr,
        user_agent: &str,
        now: u64,
    ) -> bool {
        let Some((expires, sig)) = cookie.split_once('.') else {
            return false;
        };
        expires.parse::<u64>().is_ok_and(|e| now <= e)
            && self.check(
                &format!("k|{expires}|{}", binding(site, ip, user_agent)),
                sig,
            )
    }
}

/// The clearance cookie's value in a request, if present.
pub fn cookie_value(headers: &wafi_http_types::HeaderMap) -> Option<&str> {
    headers
        .get_all(wafi_http_types::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// A same-origin path to return to after solving (anything else: "/").
pub fn safe_return(path: &str) -> &str {
    let ok = path.starts_with('/')
        && !path.starts_with("//")
        && !path.starts_with("/\\")
        && path.len() <= 2048
        && path.bytes().all(|b| b.is_ascii_graphic());
    if ok { path } else { "/" }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\'', "&#39;")
}

/// SHA-256 over ASCII input, returning the first 32 bits; plain JavaScript
/// so it works without a secure context and runs synchronously.
pub const SOLVER_JS: &str = r#"var wafiK=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function wafiH0(s){var l=s.length,nb=((l+8)>>6)+1,M=new Int32Array(nb*16),w=new Int32Array(64),i,j;
for(i=0;i<l;i++)M[i>>2]|=s.charCodeAt(i)<<(24-(i&3)*8);M[l>>2]|=0x80<<(24-(l&3)*8);M[nb*16-1]=l*8;
var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
for(j=0;j<nb;j++){for(i=0;i<16;i++)w[i]=M[j*16+i];
for(i=16;i<64;i++){var x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3))+w[i-7]+(((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10)))|0;}
var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
for(i=0;i<64;i++){var t1=(h+(((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)))+((e&f)^(~e&g))+wafiK[i]+w[i])|0;
var t2=((((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)))+((a&b)^(a&c)^(b&c)))|0;h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;}
return H[0]>>>0;}"#;

/// The challenge page.
pub fn page(token: &str, difficulty: u8, return_to: &str, script_nonce: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Checking your browser</title>
<style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222}}</style></head>
<body><h1>Checking your browser&hellip;</h1>
<p id="status">This takes a moment and happens once.</p>
<noscript><p>Please enable JavaScript to continue.</p></noscript>
<form id="f" method="post" action="{PATH}">
<input type="hidden" name="token" value="{token}"><input type="hidden" name="nonce" id="nonce" value="">
<input type="hidden" name="return" value="{ret}"></form>
<script nonce="{script_nonce}">{SOLVER_JS}
(function(){{var t="{token}",d={difficulty},n=0;
function step(){{for(var k=0;k<20000;k++,n++){{if(Math.clz32(wafiH0(t+n))>=d){{document.getElementById("nonce").value=String(n);document.getElementById("f").submit();return;}}}}setTimeout(step,0);}}
step();}})();</script></body></html>
"#,
        token = html_escape(token),
        ret = html_escape(return_to),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solve(token: &str) -> String {
        let bits: u32 = token.split('.').nth(2).unwrap().parse().unwrap();
        (0u64..)
            .find(|n| work(&format!("{token}{n}")) >= bits)
            .unwrap()
            .to_string()
    }

    #[test]
    fn tokens_and_clearances() {
        let c = Challenger::open(None).unwrap();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let ua = "Mozilla/5.0";
        let token = c.issue("a", ip, ua, 8, 1_000);
        let nonce = solve(&token);
        assert!(c.verify_solution(&token, &nonce, "a", ip, ua, 1_100));
        // Same /24 network is fine; other networks, browsers, expiry, forgery are not.
        assert!(c.verify_solution(
            &token,
            &nonce,
            "a",
            "198.51.100.200".parse().unwrap(),
            ua,
            1_100
        ));
        assert!(!c.verify_solution(
            &token,
            &nonce,
            "a",
            "198.51.101.7".parse().unwrap(),
            ua,
            1_100
        ));
        assert!(!c.verify_solution(&token, &nonce, "a", ip, "curl/8", 1_100));
        assert!(!c.verify_solution(&token, &nonce, "a", ip, ua, 1_400));
        let easier = token.replacen(".8.", ".1.", 1);
        assert!(!c.verify_solution(&easier, "0", "a", ip, ua, 1_100));
        let wrong = (0u64..)
            .map(|n| n.to_string())
            .find(|n| work(&format!("{token}{n}")) < 8)
            .unwrap();
        assert!(!c.verify_solution(&token, &wrong, "a", ip, ua, 1_100));

        let cookie = c.clearance("a", ip, ua, 3_600, 1_000);
        assert!(c.cleared(&cookie, "a", ip, ua, 4_000));
        assert!(!c.cleared(&cookie, "a", ip, ua, 5_000));
        assert!(!c.cleared(&cookie, "b", ip, ua, 4_000), "another site");
        assert!(!c.verify_solution(&token, &nonce, "b", ip, ua, 1_100));
        assert!(!c.cleared(&cookie, "a", "203.0.113.1".parse().unwrap(), ua, 4_000));
        assert!(!c.cleared(&cookie.replace('.', ".0"), "a", ip, ua, 4_000));
        assert!(
            !Challenger::open(None)
                .unwrap()
                .cleared(&cookie, "a", ip, ua, 4_000),
            "other keys"
        );
    }

    #[test]
    fn difficulty_grows_with_the_score_up_to_the_cap() {
        let plain = ChallengeConfig::default();
        for score in [0.0, 80.0, f64::MAX] {
            assert_eq!(plain.difficulty_for(score), 16);
        }
        let scaled = ChallengeConfig {
            max_difficulty: Some(20),
            ..plain
        };
        for (score, bits) in [
            (-1.0, 16),
            (f64::NAN, 16),
            (0.0, 16),
            (4.9, 16),
            (4.999, 17),
            (10.0, 18),
            (20.0, 20),
            (1e12, 20),
            (f64::INFINITY, 20),
        ] {
            assert_eq!(scaled.difficulty_for(score), bits, "{score}");
        }
        assert!(scaled.validate(true).is_ok());
        assert!(scaled.validate(false).is_err());
        for bad in [
            ChallengeConfig {
                max_difficulty: Some(15),
                ..plain
            },
            ChallengeConfig {
                max_difficulty: Some(25),
                ..plain
            },
            ChallengeConfig {
                score_per_bit: 0,
                ..plain
            },
        ] {
            assert!(bad.validate(true).is_err(), "{bad:?}");
        }
        assert!(plain.validate(false).is_ok());
    }

    #[test]
    fn key_persists() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-challenge");
        let a = Challenger::open(Some(&dir)).unwrap();
        let b = Challenger::open(Some(&dir)).unwrap();
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(b.cleared(
            &a.clearance("a", ip, "ua", 60, 0),
            "a",
            "2001:db8::ffff".parse().unwrap(),
            "ua",
            1
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn helpers() {
        let mut h = wafi_http_types::HeaderMap::new();
        h.insert(
            "cookie",
            "a=1; wafi_clearance=123.abc; b=2".parse().unwrap(),
        );
        assert_eq!(cookie_value(&h), Some("123.abc"));
        assert_eq!(safe_return("/shop?x=1"), "/shop?x=1");
        for bad in ["//evil.example", "/\\evil", "https://evil", "/a b"] {
            assert_eq!(safe_return(bad), "/");
        }
        let page = page("1.2.3.x", 16, "/\"><script>", "n0nce");
        assert!(!page.contains("\"><script>") && page.contains("nonce=\"n0nce\""));
    }

    /// The browser's hash must agree with the server's.
    #[test]
    fn javascript_solver_matches_rust() {
        let inputs = [
            "",
            "abc",
            "1700000300.0123456789abcdef.16.0123456789abcdef0123456789abcdef42",
            &"x".repeat(120),
        ];
        let script = format!(
            "{SOLVER_JS}\nconsole.log(JSON.stringify({}.map(wafiH0)))",
            wafi_common::json::to_string(&inputs).unwrap()
        );
        let Ok(out) = std::process::Command::new("node")
            .arg("-e")
            .arg(&script)
            .output()
        else {
            wafi_common::test_env::missing("node is not installed");
            return;
        };
        let js: Vec<u32> = wafi_common::json::from_slice(&out.stdout).expect("node output");
        let rust: Vec<u32> = inputs
            .iter()
            .map(|s| {
                let d = Sha256::digest(s.as_bytes());
                u32::from_be_bytes([d[0], d[1], d[2], d[3]])
            })
            .collect();
        assert_eq!(js, rust);
    }
}
