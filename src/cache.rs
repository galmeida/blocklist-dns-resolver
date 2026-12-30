//! Addresses found in earlier runs, kept in a file.
//!
//! Some DNS servers return only part of a name's addresses in each answer, so
//! one run may miss some of them.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::net::IpAddr;
use std::path::Path;

/// The first line of a cache file, which tells it apart from other files.
const HEADER: &str = "# blocklist-dns-resolver cache 1";

/// The addresses of each name, with the time they were last seen, in seconds
/// since the Unix epoch.
#[derive(Debug, PartialEq)]
pub struct AddressCache {
    names: BTreeMap<String, BTreeMap<IpAddr, u64>>,
    now: u64,
}

/// What the cache knows about a name besides the addresses just found.
#[derive(Debug, Default, PartialEq)]
pub struct Remembered {
    /// Addresses that were not found now, but have not expired.
    pub addresses: Vec<IpAddr>,
    /// The longest time, in seconds, that an address found now was missing from
    /// the answers. `None` if no address came back after an absence.
    pub longest_absence: Option<u64>,
}

impl AddressCache {
    /// Reads a cache file. A missing or empty file is an empty cache, and any
    /// other file that is not a cache is an error.
    pub fn load(path: &Path, now: u64) -> io::Result<Self> {
        let content = match fs::read_to_string(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
            content => content?,
        };
        let invalid = |line| {
            let message = format!("line {line} is not valid in a cache file");
            io::Error::new(io::ErrorKind::InvalidData, message)
        };

        let mut names: BTreeMap<String, BTreeMap<IpAddr, u64>> = BTreeMap::new();
        let mut lines = content.lines().zip(1..);
        if lines.next().is_some_and(|(header, _)| header != HEADER) {
            return Err(invalid(1));
        }
        for (line, number) in lines {
            let (name, address, last_seen) = parse_entry(line).ok_or_else(|| invalid(number))?;
            names
                .entry(name.to_owned())
                .or_default()
                .insert(address, last_seen);
        }
        Ok(Self { names, now })
    }

    /// Stores the addresses of a name found now, and returns what else is known
    /// about it. `ttl` is in seconds.
    pub fn update(&mut self, name: &str, found: &[IpAddr], ttl: u64) -> Remembered {
        let mut remembered = Remembered::default();
        if let Some(known) = self.names.get(name) {
            // When the name was last resolved: addresses seen then were not away.
            let last_resolved = known.values().max().copied().unwrap_or_default();
            for (address, &last_seen) in known {
                let age = self.now.saturating_sub(last_seen);
                if !found.contains(address) {
                    if age < ttl {
                        remembered.addresses.push(*address);
                    }
                } else if last_seen < last_resolved {
                    remembered.longest_absence = remembered.longest_absence.max(Some(age));
                }
            }
        }
        if !found.is_empty() {
            let known = self.names.entry(name.to_owned()).or_default();
            known.extend(found.iter().map(|&address| (address, self.now)));
        }
        remembered
    }

    /// Replaces the cache file, leaving out the addresses last seen `max_ttl`
    /// seconds ago or earlier. If this fails, the old file is kept.
    pub fn save(&self, path: &Path, max_ttl: u64) -> io::Result<()> {
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(".tmp");
        let result = self
            .write(Path::new(&temporary), max_ttl)
            .and_then(|()| fs::rename(&temporary, path));
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn write(&self, path: &Path, max_ttl: u64) -> io::Result<()> {
        let mut out = BufWriter::new(fs::File::create(path)?);
        writeln!(out, "{HEADER}")?;
        for (name, addresses) in &self.names {
            for (address, last_seen) in addresses {
                if self.now.saturating_sub(*last_seen) < max_ttl {
                    writeln!(out, "{name} {address} {last_seen}")?;
                }
            }
        }
        out.flush()
    }
}

/// Parses a line with a name, an address and the time it was last seen.
fn parse_entry(line: &str) -> Option<(&str, IpAddr, u64)> {
    let mut fields = line.split(' ');
    let name = fields.next().filter(|name| !name.is_empty())?;
    let address = fields.next()?.parse().ok()?;
    let last_seen = fields.next()?.parse().ok()?;
    fields
        .next()
        .is_none()
        .then_some((name, address, last_seen))
}

#[cfg(test)]
mod tests {
    use tempfile::{tempdir, NamedTempFile};

    use super::*;

    const NAME: &str = "example.com";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Loads a cache with the given entries at a point in time.
    fn cache(entries: &[(&str, u64)], now: u64) -> AddressCache {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "{HEADER}").unwrap();
        for (address, last_seen) in entries {
            writeln!(file, "{NAME} {address} {last_seen}").unwrap();
        }
        AddressCache::load(file.path(), now).unwrap()
    }

    /// Addresses survive being written and read again.
    #[test]
    fn test_round_trip() {
        let folder = tempdir().unwrap();
        let path = folder.path().join("cache");
        let mut cache = AddressCache::load(&path, 1000).unwrap();
        cache.update(NAME, &[ip("192.0.2.1"), ip("2001:db8::1")], 60);
        cache.update("example.net", &[ip("192.0.2.1")], 60);
        cache.save(&path, 60).unwrap();

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# blocklist-dns-resolver cache 1\n\
             example.com 192.0.2.1 1000\n\
             example.com 2001:db8::1 1000\n\
             example.net 192.0.2.1 1000\n"
        );
        assert_eq!(AddressCache::load(&path, 1000).unwrap(), cache);
    }

    /// Files that are not a cache, or are damaged, are rejected. An empty file
    /// has nothing to lose, so it is accepted.
    #[test]
    fn test_other_files_are_rejected() {
        let load = |content: &str| {
            let file = NamedTempFile::new().unwrap();
            fs::write(file.path(), content).unwrap();
            AddressCache::load(file.path(), 1000).map_err(|err| err.kind())
        };
        assert!(load("").is_ok());
        let invalid = [
            "example.com\n".to_owned(),
            format!("{HEADER}0\n"),
            format!("{HEADER}\nexample.com 192.0.2.1\n"),
            format!("{HEADER}\nexample.com 192.0.2.1 1000 1\n"),
            format!("{HEADER}\nexample.com 192.0.2 1000\n"),
            format!("{HEADER}\nexample.com 192.0.2.1 -1\n"),
            format!("{HEADER}\n\n"),
        ];
        for content in invalid {
            assert_eq!(load(&content), Err(io::ErrorKind::InvalidData), "{content}");
        }
    }

    /// An address is remembered until its TTL has passed.
    #[test]
    fn test_ttl() {
        let remembered = |now, ttl| {
            let mut cache = cache(&[("192.0.2.1", 1000)], now);
            cache.update(NAME, &[], ttl).addresses
        };
        assert_eq!(remembered(1059, 60), [ip("192.0.2.1")]);
        assert!(remembered(1060, 60).is_empty());
        assert!(remembered(1000, 0).is_empty());
        // The clock was set back since the address was seen.
        assert_eq!(remembered(500, 60), [ip("192.0.2.1")]);
    }

    /// Only addresses that were not found now count as remembered, and finding
    /// an address again restarts its TTL.
    #[test]
    fn test_found_address_is_renewed() {
        let mut cache = cache(&[("192.0.2.1", 1000), ("192.0.2.2", 1000)], 1050);
        let remembered = cache.update(NAME, &[ip("192.0.2.1")], 60);
        assert_eq!(remembered.addresses, [ip("192.0.2.2")]);

        cache.now = 1100;
        let remembered = cache.update(NAME, &[], 60);
        assert_eq!(remembered.addresses, [ip("192.0.2.1")]);
    }

    /// An absence is counted only if the name was resolved without the address
    /// in the meantime.
    #[test]
    fn test_longest_absence() {
        let found = [ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3")];
        let absence = |entries: &[(&str, u64)]| {
            let mut cache = cache(entries, 1000);
            cache.update(NAME, &found, 60).longest_absence
        };
        assert_eq!(absence(&[]), None);
        assert_eq!(absence(&[("192.0.2.1", 900), ("192.0.2.2", 900)]), None);
        assert_eq!(
            absence(&[
                ("192.0.2.1", 900),
                ("192.0.2.2", 700),
                ("192.0.2.3", 800),
                ("192.0.2.4", 100)
            ]),
            Some(300)
        );
    }

    /// Expired addresses are not written.
    #[test]
    fn test_save_removes_expired_addresses() {
        let folder = tempdir().unwrap();
        let path = folder.path().join("cache");
        let cache = cache(&[("192.0.2.1", 940), ("192.0.2.2", 941)], 1000);
        cache.save(&path, 60).unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content, format!("{HEADER}\nexample.com 192.0.2.2 941\n"));
    }

    /// If the new file cannot take the place of the old one, nothing is left
    /// behind.
    #[test]
    fn test_failed_save_leaves_no_file() {
        let folder = tempdir().unwrap();
        let path = folder.path().join("cache");
        fs::create_dir(&path).unwrap();
        assert!(cache(&[], 1000).save(&path, 60).is_err());
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
    }
}
