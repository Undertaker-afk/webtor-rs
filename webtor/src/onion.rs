use std::fmt::{self, Display};
use std::str::FromStr;

use safelog::DisplayRedacted as _;
use tor_hscrypto::pk::{HsId, HSID_ONION_SUFFIX};
use url::Url;

/// A parsed v3 onion service address (`.onion`).
///
/// Wraps [`tor_hscrypto::pk::HsId`] which stores the decoded ed25519 public
/// key and validates the checksum and version byte during parsing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OnionAddress(HsId);

impl OnionAddress {
    /// Returns a reference to the inner [`HsId`].
    pub fn as_hsid(&self) -> &HsId {
        &self.0
    }

    /// Consumes the `OnionAddress` and returns the inner [`HsId`].
    pub fn into_hsid(self) -> HsId {
        self.0
    }

    /// Attempts to extract an `OnionAddress` from a [`Url`]'s host.
    ///
    /// Returns `Ok(None)` if the host does not end in `.onion`.
    /// Returns `Ok(Some(OnionAddress))` on successful parsing.
    /// Returns `Err` if the host ends in `.onion` but is malformed.
    pub fn from_url(url: &Url) -> Result<Option<Self>, HsIdParseError> {
        let host = match url.host_str() {
            Some(h) => h,
            None => return Ok(None),
        };

        if !host.rsplit('.').next().map_or(false, |part| part.eq_ignore_ascii_case("onion")) {
            return Ok(None);
        }

        // A v3 .onion address is exactly 56 base32 chars + ".onion" (6 chars) = 62 chars.
        // Extract the last 62 characters from the host to handle subdomains like
        // "www.25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion"
        const ONION_ADDR_LEN: usize = 56 + HSID_ONION_SUFFIX.len(); // 62
        let candidate = if host.len() >= ONION_ADDR_LEN {
            &host[host.len() - ONION_ADDR_LEN..]
        } else {
            // Host ends in .onion but is shorter than a v3 address — parse directly
            // so the error propagates (e.g. "notavalid.onion")
            host
        };

        let hs_id: HsId = candidate.parse()?;
        Ok(Some(OnionAddress(hs_id)))
    }
}

impl FromStr for OnionAddress {
    type Err = HsIdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hs_id: HsId = s.parse()?;
        Ok(OnionAddress(hs_id))
    }
}

impl Display for OnionAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.display_unredacted())
    }
}

/// Checks whether the given host string is a `.onion` address.
///
/// This is a lightweight check that only verifies the suffix and basic
/// structure — it does not validate the checksum or version byte.
pub fn is_onion_address(host: &str) -> bool {
    let host = host.trim();

    if host.is_empty() {
        return false;
    }

    // Must end with .onion (case-insensitive)
    if !host
        .as_bytes()
        .ends_with(HSID_ONION_SUFFIX.as_bytes())
    {
        return false;
    }

    // A v3 .onion address is exactly 56 base32 chars + ".onion" (6 chars) = 62 chars.
    // Check the last 62 characters of the host so subdomains don't interfere.
    const ONION_ADDR_LEN: usize = 56 + HSID_ONION_SUFFIX.len(); // 62
    if host.len() < ONION_ADDR_LEN {
        return false;
    }

    let candidate = &host[host.len() - ONION_ADDR_LEN..];

    // The character before the v3 address (if any) must be a dot (subdomain boundary)
    // or we're at the start of the string.
    if host.len() > ONION_ADDR_LEN && host.as_bytes()[host.len() - ONION_ADDR_LEN - 1] != b'.' {
        return false;
    }

    let base = &candidate[..candidate.len() - HSID_ONION_SUFFIX.len()];
    base.len() == 56 && base.bytes().all(|b| b.is_ascii_alphanumeric())
}

// Re-export the parse error from tor-hscrypto
pub use tor_hscrypto::pk::HsIdParseError;

#[cfg(test)]
mod tests {
    use super::*;

    // Known valid v3 onion address from C Tor test vectors
    // pubkey hex: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
    const VALID_V3_ONION: &str =
        "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion";

    #[test]
    fn parse_valid_v3_onion() {
        let addr: OnionAddress = VALID_V3_ONION.parse().unwrap();
        assert_eq!(addr.to_string(), VALID_V3_ONION);
    }

    #[test]
    fn parse_valid_v3_onion_uppercase() {
        // HsId::from_str converts to uppercase for base32 decoding
        let upper = VALID_V3_ONION.to_uppercase();
        let addr: OnionAddress = upper.parse().unwrap();
        assert_eq!(addr.to_string().to_lowercase(), VALID_V3_ONION);
    }

    #[test]
    fn parse_valid_v3_onion_mixed_case() {
        let mixed: String = VALID_V3_ONION
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect();
        let addr: OnionAddress = mixed.parse().unwrap();
        assert_eq!(addr.to_string().to_lowercase(), VALID_V3_ONION);
    }

    #[test]
    fn reject_invalid_v2_length() {
        // v2 onion addresses are shorter (16 chars) — should fail
        let err = "aaaaaaaaaaaaaaaa.onion".parse::<OnionAddress>();
        assert!(err.is_err(), "v2-length address should be rejected");
    }

    #[test]
    fn reject_missing_onion_suffix() {
        let err = "notanaddress".parse::<OnionAddress>();
        assert!(matches!(err, Err(HsIdParseError::NotOnionDomain)));
    }

    #[test]
    fn reject_bare_onion_suffix() {
        let err = ".onion".parse::<OnionAddress>();
        // ".onion" strips to empty string, which fails data extraction -> InvalidData
        assert!(err.is_err());
    }

    #[test]
    fn reject_at_symbol() {
        let err = "@.onion".parse::<OnionAddress>();
        assert!(matches!(err, Err(HsIdParseError::InvalidBase32(_))));
    }

    #[test]
    fn reject_too_short_base32() {
        let err = "aaaa.onion".parse::<OnionAddress>();
        assert!(err.is_err());
    }

    #[test]
    fn reject_subdomain() {
        // HsId::from_str rejects subdomains
        let err = format!("www.{}", VALID_V3_ONION).parse::<OnionAddress>();
        assert!(matches!(err, Err(HsIdParseError::HsIdContainsSubdomain)));
    }

    #[test]
    fn reject_wrong_checksum() {
        // Modify one character in the base32 to break the checksum
        let mut chars: Vec<char> = VALID_V3_ONION.chars().collect();
        // Flip one char that isn't the .onion suffix
        let idx = if chars[0] == '2' { 5 } else { 0 };
        chars[idx] = if chars[idx] == 'a' { 'b' } else { 'a' };
        let corrupted: String = chars.into_iter().collect();
        let err = corrupted.parse::<OnionAddress>();
        assert!(matches!(err, Err(HsIdParseError::WrongChecksum)));
    }

    #[test]
    fn is_onion_address_valid() {
        assert!(is_onion_address(VALID_V3_ONION));
    }

    #[test]
    fn is_onion_address_rejects_regular() {
        assert!(!is_onion_address("example.com"));
        assert!(!is_onion_address("127.0.0.1"));
        assert!(!is_onion_address("localhost"));
    }

    #[test]
    fn is_onion_address_rejects_empty() {
        assert!(!is_onion_address(""));
    }

    #[test]
    fn is_onion_address_rejects_v2_length() {
        assert!(!is_onion_address("aaaaaaaaaaaaaaaa.onion"));
    }

    #[test]
    fn is_onion_address_accepts_v3_with_subdomain() {
        // is_onion_address checks the last segment — which is 56 chars
        let with_sub = format!("www.{}", VALID_V3_ONION);
        assert!(is_onion_address(&with_sub));
    }

    #[test]
    fn from_url_valid_onion() {
        let url = Url::parse(&format!("http://{}", VALID_V3_ONION)).unwrap();
        let result = OnionAddress::from_url(&url).unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap().to_string(), VALID_V3_ONION);
    }

    #[test]
    fn from_url_with_path() {
        let url = Url::parse(&format!("http://{}/some/path?q=1", VALID_V3_ONION)).unwrap();
        let result = OnionAddress::from_url(&url).unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn from_url_with_subdomain() {
        let url = Url::parse(&format!("http://www.{}", VALID_V3_ONION)).unwrap();
        let result = OnionAddress::from_url(&url).unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap().to_string(), VALID_V3_ONION);
    }

    #[test]
    fn from_url_regular_url() {
        let url = Url::parse("https://example.com/path").unwrap();
        let result = OnionAddress::from_url(&url).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn from_url_false_positive_subdomain_tld() {
        // "something.onion.example.com" has "onion" in a subdomain but not as TLD
        let url = Url::parse("http://something.onion.example.com").unwrap();
        let result = OnionAddress::from_url(&url).unwrap();
        assert!(result.is_none(), "should not treat subdomain 'onion' as .onion TLD");
    }

    #[test]
    fn from_url_malformed_onion() {
        let url = Url::parse("http://notavalid.onion").unwrap();
        let result = OnionAddress::from_url(&url);
        assert!(result.is_err());
    }

    #[test]
    fn from_url_no_host() {
        let url = Url::parse("data:text/plain,hello").unwrap();
        let result = OnionAddress::from_url(&url).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn roundtrip_display_fromstr() {
        let addr: OnionAddress = VALID_V3_ONION.parse().unwrap();
        let s = addr.to_string();
        let parsed_again: OnionAddress = s.parse().unwrap();
        assert_eq!(addr, parsed_again);
    }

    #[test]
    fn hsid_accessors() {
        let addr: OnionAddress = VALID_V3_ONION.parse().unwrap();
        let hs_id = addr.as_hsid();
        let cloned = *hs_id;
        let into_hsid = addr.into_hsid();
        assert_eq!(cloned, into_hsid);
    }
}
