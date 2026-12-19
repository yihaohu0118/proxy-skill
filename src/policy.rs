//! Which destinations go through the tunnel.

use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub net: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, p.parse::<u8>().ok()?),
            None => (s, 32),
        };
        if prefix > 32 {
            return None;
        }
        let ip: Ipv4Addr = ip.trim().parse().ok()?;
        let mask = Self::mask(prefix);
        Some(Cidr { net: Ipv4Addr::from(u32::from(ip) & mask), prefix })
    }

    fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.prefix) == u32::from(self.net)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    All,
    Cidr(Cidr),
    /// Matches the name itself and every subdomain. Stored without a leading dot.
    Domain(String),
}

impl Rule {
    pub fn parse(s: &str) -> Result<Rule, String> {
        let s = s.trim();
        if s == "*" || s == "all" {
            return Ok(Rule::All);
        }
        if s.chars().next().is_some_and(|c| c.is_ascii_digit())
            && s.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '/')
        {
            return Cidr::parse(s).map(Rule::Cidr).ok_or_else(|| format!("bad CIDR: {s}"));
        }
        let d = s.trim_start_matches("*.").trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() || !d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
            return Err(format!("bad route entry: {s}"));
        }
        Ok(Rule::Domain(d))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Tunnel,
    Direct,
    Reject,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub rules: Vec<Rule>,
    pub direct_others: bool,
}

impl Policy {
    pub fn new(entries: &[String], direct_others: bool) -> Result<Policy, String> {
        let rules = entries.iter().map(|e| Rule::parse(e)).collect::<Result<Vec<_>, _>>()?;
        Ok(Policy { rules, direct_others })
    }

    fn other(&self) -> Decision {
        if self.direct_others {
            Decision::Direct
        } else {
            Decision::Reject
        }
    }

    pub fn for_ip(&self, ip: IpAddr) -> Decision {
        let IpAddr::V4(v4) = ip else {
            // The tunnel is IPv4 only.
            return self.other();
        };
        let hit = self.rules.iter().any(|r| match r {
            Rule::All => true,
            Rule::Cidr(c) => c.contains(v4),
            Rule::Domain(_) => false,
        });
        if hit {
            Decision::Tunnel
        } else {
            self.other()
        }
    }

    /// `Some(Tunnel)` if a domain rule (or `*`) matches the name; `None` means
    /// "decide by address after resolving".
    pub fn for_domain(&self, name: &str) -> Option<Decision> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let hit = self.rules.iter().any(|r| match r {
            Rule::All => true,
            Rule::Domain(d) => name == *d || name.ends_with(&format!(".{d}")),
            Rule::Cidr(_) => false,
        });
        hit.then_some(Decision::Tunnel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
        assert_eq!(Cidr::parse("10.1.2.3/16").unwrap().net, Ipv4Addr::new(10, 1, 0, 0));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(Cidr::parse("10.0.0.1").unwrap().contains(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(Cidr::parse("10.0.0.0/33").is_none());
    }

    #[test]
    fn decisions() {
        let p = Policy::new(&["10.0.0.0/8".into(), ".intra.example.edu".into()], false).unwrap();
        assert_eq!(p.for_ip("10.3.4.5".parse().unwrap()), Decision::Tunnel);
        assert_eq!(p.for_ip("1.1.1.1".parse().unwrap()), Decision::Reject);
        assert_eq!(p.for_ip("::1".parse().unwrap()), Decision::Reject);
        assert_eq!(p.for_domain("git.intra.example.edu"), Some(Decision::Tunnel));
        assert_eq!(p.for_domain("INTRA.example.edu."), Some(Decision::Tunnel));
        assert_eq!(p.for_domain("notintra.example.edu"), None);
        let p = Policy::new(&["10.0.0.0/8".into()], true).unwrap();
        assert_eq!(p.for_ip("1.1.1.1".parse().unwrap()), Decision::Direct);
        let p = Policy::new(&["*".into()], false).unwrap();
        assert_eq!(p.for_ip("1.1.1.1".parse().unwrap()), Decision::Tunnel);
        assert_eq!(p.for_domain("example.com"), Some(Decision::Tunnel));
        assert!(Policy::new(&["bad entry!".into()], false).is_err());
    }
}
