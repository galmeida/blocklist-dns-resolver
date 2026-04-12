//! DNS record types module

#[cfg(test)]
mod types {
    use std::fmt;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    /// Error type for DNS record parsing failures.
    #[derive(Debug, PartialEq)]
    pub enum ParseError {
        /// The record type string is not recognized (expected "A", "AAAA", or "CNAME").
        UnknownRecordType(String),
        /// The value could not be parsed for the given record type.
        InvalidValue(String),
    }

    impl fmt::Display for ParseError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::UnknownRecordType(t) => write!(f, "unknown record type: {t}"),
                Self::InvalidValue(v) => write!(f, "invalid value: {v}"),
            }
        }
    }

    /// Internal representation of a DNS record.
    #[derive(Debug, PartialEq)]
    pub enum DnsRecord {
        A(Ipv4Addr),
        Aaaa(Ipv6Addr),
        Cname(String),
    }

    impl DnsRecord {
        /// Serializes the record to its text representation.
        pub fn to_text(&self) -> String {
            match self {
                Self::A(addr) => addr.to_string(),
                Self::Aaaa(addr) => addr.to_string(),
                Self::Cname(name) => name.clone(),
            }
        }

        /// Parses a text representation back into a `DnsRecord`.
        ///
        /// `record_type` must be one of "A", "AAAA", or "CNAME".
        pub fn from_text(record_type: &str, value: &str) -> Result<Self, ParseError> {
            match record_type {
                "A" => {
                    let addr = Ipv4Addr::from_str(value)
                        .map_err(|_| ParseError::InvalidValue(value.to_string()))?;
                    Ok(Self::A(addr))
                }
                "AAAA" => {
                    let addr = Ipv6Addr::from_str(value)
                        .map_err(|_| ParseError::InvalidValue(value.to_string()))?;
                    Ok(Self::Aaaa(addr))
                }
                "CNAME" => Ok(Self::Cname(value.to_string())),
                _ => Err(ParseError::UnknownRecordType(record_type.to_string())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::types::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use proptest::prelude::*;

    /// Validates: Requirements 7.1
    /// Justification: Verifies that an A record round-trips correctly through
    /// to_text/from_text with a concrete example. Catches basic serialization bugs.
    #[test]
    fn test_a_record_round_trip() {
        let record = DnsRecord::A(Ipv4Addr::new(93, 184, 216, 34));
        let text = record.to_text();
        assert_eq!(text, "93.184.216.34");
        let parsed = DnsRecord::from_text("A", &text).unwrap();
        assert_eq!(parsed, record);
    }

    /// Validates: Requirements 7.2
    /// Justification: Verifies that an AAAA record round-trips correctly through
    /// to_text/from_text with a concrete example. Catches IPv6 serialization bugs.
    #[test]
    fn test_aaaa_record_round_trip() {
        let record = DnsRecord::Aaaa(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946));
        let text = record.to_text();
        let parsed = DnsRecord::from_text("AAAA", &text).unwrap();
        assert_eq!(parsed, record);
    }

    /// Validates: Requirements 7.3
    /// Justification: Verifies that a CNAME record round-trips correctly through
    /// to_text/from_text. Catches string handling bugs in CNAME serialization.
    #[test]
    fn test_cname_record_round_trip() {
        let record = DnsRecord::Cname("www.example.com".to_string());
        let text = record.to_text();
        assert_eq!(text, "www.example.com");
        let parsed = DnsRecord::from_text("CNAME", &text).unwrap();
        assert_eq!(parsed, record);
    }

    /// Validates: Requirements 7.1, 7.2, 7.3
    /// Justification: Ensures from_text rejects unknown record types, preventing
    /// silent misclassification of DNS records.
    #[test]
    fn test_unknown_record_type() {
        let result = DnsRecord::from_text("MX", "mail.example.com");
        assert_eq!(result, Err(ParseError::UnknownRecordType("MX".to_string())));
    }

    /// Validates: Requirements 7.1
    /// Justification: Ensures from_text rejects malformed IPv4 values rather than
    /// panicking or producing garbage data.
    #[test]
    fn test_invalid_a_value() {
        let result = DnsRecord::from_text("A", "not-an-ip");
        assert!(matches!(result, Err(ParseError::InvalidValue(_))));
    }

    /// Validates: Requirements 7.2
    /// Justification: Ensures from_text rejects malformed IPv6 values rather than
    /// panicking or producing garbage data.
    #[test]
    fn test_invalid_aaaa_value() {
        let result = DnsRecord::from_text("AAAA", "not-an-ipv6");
        assert!(matches!(result, Err(ParseError::InvalidValue(_))));
    }

    // Validates: Property 5 (DNS record serialization round-trip), Requirements 7.1
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_a_record_round_trip(a in any::<u32>()) {
            let addr = Ipv4Addr::from(a);
            let record = DnsRecord::A(addr);
            let text = record.to_text();
            let parsed = DnsRecord::from_text("A", &text).unwrap();
            prop_assert_eq!(parsed, record);
        }
    }

    // Validates: Property 5 (DNS record serialization round-trip), Requirements 7.2
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_aaaa_record_round_trip(a in any::<u128>()) {
            let addr = Ipv6Addr::from(a);
            let record = DnsRecord::Aaaa(addr);
            let text = record.to_text();
            let parsed = DnsRecord::from_text("AAAA", &text).unwrap();
            prop_assert_eq!(parsed, record);
        }
    }

    // Validates: Property 5 (DNS record serialization round-trip), Requirements 7.3
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_cname_record_round_trip(domain in "[a-z]{1,10}\\.[a-z]{2,5}") {
            let record = DnsRecord::Cname(domain);
            let text = record.to_text();
            let parsed = DnsRecord::from_text("CNAME", &text).unwrap();
            prop_assert_eq!(parsed, record);
        }
    }
}
