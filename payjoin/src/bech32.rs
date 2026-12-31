use bitcoin::bech32::primitives::decode::{CheckedHrpstring, CheckedHrpstringError};
use bitcoin::bech32::{self, EncodeError, Hrp, NoChecksum};

pub mod nochecksum {
    use super::*;

    pub fn decode(encoded: &str) -> Result<(Hrp, Vec<u8>), CheckedHrpstringError> {
        let hrp_string = CheckedHrpstring::new::<NoChecksum>(encoded)?;
        Ok((hrp_string.hrp(), hrp_string.byte_iter().collect::<Vec<u8>>()))
    }

    pub fn encode(hrp: Hrp, data: &[u8]) -> Result<String, EncodeError> {
        bech32::encode_upper::<NoChecksum>(hrp, data)
    }

    /// Whether `encoded` is the one encoding of `data`: uppercase, with the fewest characters
    /// that hold it and the leftover bits of the last character set to zero. [`decode`] accepts
    /// other strings for the same bytes.
    pub fn is_canonical(encoded: &str, hrp: Hrp, data: &[u8]) -> bool {
        encode(hrp, data).is_ok_and(|canonical| canonical == encoded)
    }

    #[cfg(feature = "v2")]
    pub fn encode_to_fmt(
        f: &mut core::fmt::Formatter,
        hrp: Hrp,
        data: &[u8],
    ) -> Result<(), EncodeError> {
        bech32::encode_upper_to_fmt::<NoChecksum, core::fmt::Formatter>(f, hrp, data)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn bech32_for_qr() {
        let bytes = vec![0u8, 1, 2, 3, 31, 32, 33, 95, 0, 96, 127, 128, 129, 254, 255, 0];
        let hrp = Hrp::parse("STUFF").unwrap();
        let encoded = nochecksum::encode(hrp, &bytes).unwrap();
        let decoded = nochecksum::decode(&encoded).unwrap();
        assert_eq!(decoded, (hrp, bytes.to_vec()));

        // no checksum
        assert_eq!(
            encoded.len() as f32,
            (hrp.as_str().len() + 1) as f32 + (bytes.len() as f32 * 8.0 / 5.0).ceil()
        );

        assert_eq!(encoded, encoded.to_ascii_uppercase());

        // should not error
        let corrupted = encoded + "QQPP";
        let decoded = nochecksum::decode(&corrupted).unwrap();
        assert_eq!(decoded.0, hrp);
        assert_ne!(decoded, (hrp, bytes.to_vec()));
    }

    #[test]
    fn canonical_encoding() {
        let hrp = Hrp::parse("EX").unwrap();
        let bytes = [0xff; 3];
        let encoded = nochecksum::encode(hrp, &bytes).unwrap();
        assert_eq!(encoded, "EX1LLLL7");
        assert!(nochecksum::is_canonical(&encoded, hrp, &bytes));

        // Lowercase, nonzero leftover bits and an extra character each decode to the same bytes
        for other in ["ex1llll7", "EX1LLLLL", "EX1LLLL7Q"] {
            assert_eq!(nochecksum::decode(other).unwrap(), (hrp, bytes.to_vec()), "{other}");
            assert!(!nochecksum::is_canonical(other, hrp, &bytes), "{other}");
        }
    }
}
