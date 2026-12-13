//! Server bans (`612`/`614`/`615`) and the pattern matching shared with channel bans.

use std::net::IpAddr;

/// A banned address pattern or nick.
#[derive(Clone, Debug)]
pub struct Ban {
    /// Nick, or address pattern (`a.b.c.d`, `a.b.c.` prefix, `*`/`?` wildcards).
    pub target: String,
    /// Who set it.
    pub setter: String,
    /// Reason text.
    pub reason: String,
    /// When, Unix seconds.
    pub time: u64,
    /// Seconds it lasts (0: forever).
    pub timeout: u64,
}

impl Ban {
    fn expired(&self, now: u64) -> bool {
        self.timeout != 0 && self.time.saturating_add(self.timeout) <= now
    }
}

/// The stored form of a ban target: `nick!*` is the nick, `*!<ip>` the address pattern, so the
/// spellings other servers use for the same ban do not pile up next to ours.
#[must_use]
pub fn normalise_target(target: &str) -> String {
    match target.split_once('!') {
        Some((n, "*")) if !n.is_empty() && n != "*" => n.to_owned(),
        Some(("*", i)) if !i.is_empty() => i.to_owned(),
        _ => target.to_owned(),
    }
}

/// All server bans.
#[derive(Debug, Default)]
pub struct Bans {
    /// Address bans.
    pub ips: Vec<Ban>,
    /// Nick bans.
    pub nicks: Vec<Ban>,
}

/// Does `target` look like an address pattern rather than a nick? Nicks cannot contain `.`
/// (07 §11.1), so any dot, or a bare `*`, makes it an address pattern.
#[must_use]
pub fn is_ip_pattern(target: &str) -> bool {
    target.contains('.') || target == "*"
}

/// Glob match with `*` and `?`; a pattern ending in `.` matches by prefix (`10.1.`).
#[must_use]
pub fn ip_match(pattern: &str, ip: &str) -> bool {
    if pattern.ends_with('.') && !pattern.contains(['*', '?']) {
        return ip.starts_with(pattern);
    }
    glob(pattern.as_bytes(), ip.as_bytes())
}

/// Case-insensitive glob with `*` and `?`.
#[must_use]
pub fn glob(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&s[si])) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match a `nick`, `ip-pattern` or `nick!ip-pattern` target against a user.
#[must_use]
pub fn target_matches(target: &str, nick: &str, ip: &str) -> bool {
    if let Some((n, i)) = target.split_once('!') {
        return glob(n.as_bytes(), nick.as_bytes()) && ip_match(i, ip);
    }
    if is_ip_pattern(target) {
        ip_match(target, ip)
    } else {
        target.eq_ignore_ascii_case(nick)
    }
}

impl Bans {
    /// Drop expired entries.
    pub fn expire(&mut self, now: u64) {
        self.ips.retain(|b| !b.expired(now));
        self.nicks.retain(|b| !b.expired(now));
    }

    /// The ban that applies to a connecting address, if any.
    #[must_use]
    pub fn ip_banned(&self, ip: &IpAddr, now: u64) -> Option<&Ban> {
        let s = ip.to_string();
        self.ips
            .iter()
            .find(|b| !b.expired(now) && !b.target.contains('!') && ip_match(&b.target, &s))
    }

    /// The ban that applies to a nick, if any.
    #[must_use]
    pub fn nick_banned(&self, nick: &str, ip: &str, now: u64) -> Option<&Ban> {
        self.nicks
            .iter()
            .chain(&self.ips)
            .find(|b| {
                !b.expired(now) && b.target.contains('!') && target_matches(&b.target, nick, ip)
            })
            .or_else(|| {
                self.nicks
                    .iter()
                    .find(|b| !b.expired(now) && b.target.eq_ignore_ascii_case(nick))
            })
    }

    /// Add (or replace) a ban; returns `true` when it was new.
    pub fn add(&mut self, mut ban: Ban) -> bool {
        ban.target = normalise_target(&ban.target);
        let list = if is_ip_pattern(&ban.target) {
            &mut self.ips
        } else {
            &mut self.nicks
        };
        if let Some(slot) = list
            .iter_mut()
            .find(|b| b.target.eq_ignore_ascii_case(&ban.target))
        {
            *slot = ban;
            false
        } else {
            list.push(ban);
            true
        }
    }

    /// Remove a ban; `true` when something was removed.
    pub fn remove(&mut self, target: &str) -> bool {
        let target = &normalise_target(target);
        let list = if is_ip_pattern(target) {
            &mut self.ips
        } else {
            &mut self.nicks
        };
        let n = list.len();
        list.retain(|b| !b.target.eq_ignore_ascii_case(target));
        list.len() != n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_spellings_of_one_ban_are_one_entry() {
        let ban = |t: &str| Ban {
            target: t.into(),
            setter: "x".into(),
            reason: String::new(),
            time: 0,
            timeout: 0,
        };
        let mut b = Bans::default();
        assert!(b.add(ban("1.2.3.4")));
        assert!(!b.add(ban("*!1.2.3.4")));
        assert!(b.add(ban("bob!*")));
        assert!(!b.add(ban("Bob")));
        assert_eq!((b.ips.len(), b.nicks.len()), (1, 1));
        assert!(b.remove("*!1.2.3.4"));
        assert!(b.remove("bob!*"));
        assert!(b.ips.is_empty() && b.nicks.is_empty());
        assert_eq!(normalise_target("al!10.1."), "al!10.1.");
    }

    #[test]
    fn patterns() {
        assert!(ip_match("10.1.", "10.1.2.3"));
        assert!(!ip_match("10.1.", "10.2.2.3"));
        assert!(ip_match("10.*.2.?", "10.77.2.3"));
        assert!(ip_match("1.2.3.4", "1.2.3.4"));
        assert!(!ip_match("1.2.3.4", "1.2.3.44"));
        assert!(target_matches("bob!10.1.", "Bob", "10.1.2.3"));
        assert!(!target_matches("bob!10.1.", "al", "10.1.2.3"));
        assert!(target_matches("Bob", "bob", "9.9.9.9"));
    }

    #[test]
    fn list_semantics() {
        let mut b = Bans::default();
        let ban = |t: &str, timeout| Ban {
            target: t.into(),
            setter: "m".into(),
            reason: String::new(),
            time: 100,
            timeout,
        };
        assert!(b.add(ban("1.2.3.", 0)));
        assert!(b.add(ban("evil", 10)));
        assert!(!b.add(ban("EVIL", 10)));
        assert!(b.ip_banned(&"1.2.3.9".parse().unwrap(), 5000).is_some());
        assert!(b.nick_banned("evil", "1.2.3.4", 105).is_some());
        assert!(b.nick_banned("evil", "1.2.3.4", 110).is_none());
        b.expire(200);
        assert_eq!(b.nicks.len(), 0);
        assert!(b.remove("1.2.3."));
        assert!(!b.remove("1.2.3."));
    }
}
