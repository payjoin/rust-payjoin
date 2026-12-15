//! Serde for the post-quantum byte fields of session events: a lowercase hex string in a
//! human-readable format such as JSON, and a byte string in a binary one.
//!
//! Serde's own form for a byte vector or array is a sequence of numbers in either kind of format,
//! about four characters a byte in JSON, and these fields run to more than a kilobyte. Use it with
//! `#[serde(with = "crate::pq::hex_bytes")]`, or call it from a hand-written impl.

use std::fmt;

use bitcoin::hex::{DisplayHex, FromHex};
use serde::{de, Deserializer, Serializer};

/// A type a stored byte field holds: a vector of any length, or an array, inline or boxed, of
/// exactly its own length.
pub(crate) trait ByteField: Sized {
    fn as_bytes(&self) -> &[u8];

    /// Takes `bytes`, or returns the one length this type holds.
    fn from_vec(bytes: Vec<u8>) -> Result<Self, usize>;
}

impl ByteField for Vec<u8> {
    fn as_bytes(&self) -> &[u8] { self }

    fn from_vec(bytes: Vec<u8>) -> Result<Self, usize> { Ok(bytes) }
}

impl<const N: usize> ByteField for [u8; N] {
    fn as_bytes(&self) -> &[u8] { self }

    fn from_vec(bytes: Vec<u8>) -> Result<Self, usize> { bytes.try_into().map_err(|_| N) }
}

impl<const N: usize> ByteField for Box<[u8; N]> {
    fn as_bytes(&self) -> &[u8] { &self[..] }

    fn from_vec(bytes: Vec<u8>) -> Result<Self, usize> { bytes.try_into().map_err(|_| N) }
}

pub(crate) fn serialize<T, S>(bytes: &T, serializer: S) -> Result<S::Ok, S::Error>
where
    T: ByteField,
    S: Serializer,
{
    let bytes = bytes.as_bytes();
    if serializer.is_human_readable() {
        serializer.serialize_str(&bytes.to_lower_hex_string())
    } else {
        serializer.serialize_bytes(bytes)
    }
}

/// Reads what [`serialize`] writes. A fixed-size array refuses a byte string of another length.
pub(crate) fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: ByteField,
    D: Deserializer<'de>,
{
    let bytes = if deserializer.is_human_readable() {
        deserializer.deserialize_str(BytesVisitor)?
    } else {
        deserializer.deserialize_byte_buf(BytesVisitor)?
    };
    let len = bytes.len();
    T::from_vec(bytes)
        .map_err(|expected| de::Error::invalid_length(len, &format!("{expected} bytes").as_str()))
}

struct BytesVisitor;

impl<'de> de::Visitor<'de> for BytesVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a hex string or a byte string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Vec::from_hex(v).map_err(|e| E::custom(format_args!("invalid hex string: {e}")))
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> { Ok(v.to_vec()) }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> { Ok(v) }
}

/// A binary serde format for tests: a value that is a byte string, alone or in a newtype, becomes
/// those bytes, and `is_human_readable` is false. Nothing else is supported. Reading hands the
/// visitor a byte buffer, or with [`from_borrowed_bytes`] borrowed bytes.
#[cfg(test)]
pub(crate) mod binary {
    use std::fmt;

    use serde::de::{self, DeserializeOwned, Visitor};
    use serde::ser::{self, Impossible, Serialize};

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct Error(String);

    impl fmt::Display for Error {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
    }

    impl std::error::Error for Error {}

    impl ser::Error for Error {
        fn custom<T: fmt::Display>(msg: T) -> Self { Error(msg.to_string()) }
    }

    impl de::Error for Error {
        fn custom<T: fmt::Display>(msg: T) -> Self { Error(msg.to_string()) }
    }

    pub(crate) fn to_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
        value.serialize(Serializer)
    }

    pub(crate) fn from_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
        T::deserialize(Deserializer { bytes, owned: true })
    }

    pub(crate) fn from_borrowed_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
        T::deserialize(Deserializer { bytes, owned: false })
    }

    struct Serializer;

    fn unsupported<T>() -> Result<T, Error> { Err(Error("only byte strings".to_owned())) }

    macro_rules! unsupported {
        ($($method:ident($($ty:ty),*);)*) => {
            $(fn $method(self, $(_: $ty),*) -> Result<Self::Ok, Error> { unsupported() })*
        };
    }

    impl ser::Serializer for Serializer {
        type Ok = Vec<u8>;
        type Error = Error;
        type SerializeSeq = Impossible<Vec<u8>, Error>;
        type SerializeTuple = Impossible<Vec<u8>, Error>;
        type SerializeTupleStruct = Impossible<Vec<u8>, Error>;
        type SerializeTupleVariant = Impossible<Vec<u8>, Error>;
        type SerializeMap = Impossible<Vec<u8>, Error>;
        type SerializeStruct = Impossible<Vec<u8>, Error>;
        type SerializeStructVariant = Impossible<Vec<u8>, Error>;

        fn is_human_readable(&self) -> bool { false }

        fn serialize_bytes(self, v: &[u8]) -> Result<Vec<u8>, Error> { Ok(v.to_vec()) }

        fn serialize_newtype_struct<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            value: &T,
        ) -> Result<Vec<u8>, Error> {
            value.serialize(self)
        }

        unsupported! {
            serialize_bool(bool);
            serialize_i8(i8);
            serialize_i16(i16);
            serialize_i32(i32);
            serialize_i64(i64);
            serialize_u8(u8);
            serialize_u16(u16);
            serialize_u32(u32);
            serialize_u64(u64);
            serialize_f32(f32);
            serialize_f64(f64);
            serialize_char(char);
            serialize_str(&str);
            serialize_none();
            serialize_unit();
            serialize_unit_struct(&'static str);
            serialize_unit_variant(&'static str, u32, &'static str);
        }

        fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<Vec<u8>, Error> {
            unsupported()
        }

        fn serialize_newtype_variant<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> Result<Vec<u8>, Error> {
            unsupported()
        }

        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
            unsupported()
        }

        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Error> { unsupported() }

        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleStruct, Error> {
            unsupported()
        }

        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleVariant, Error> {
            unsupported()
        }

        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Error> {
            unsupported()
        }

        fn serialize_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStruct, Error> {
            unsupported()
        }

        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStructVariant, Error> {
            unsupported()
        }
    }

    struct Deserializer<'a> {
        bytes: &'a [u8],
        owned: bool,
    }

    impl<'de> de::Deserializer<'de> for Deserializer<'_> {
        type Error = Error;

        fn is_human_readable(&self) -> bool { false }

        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            if self.owned {
                visitor.visit_byte_buf(self.bytes.to_vec())
            } else {
                visitor.visit_bytes(self.bytes)
            }
        }

        fn deserialize_newtype_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            visitor: V,
        ) -> Result<V::Value, Error> {
            visitor.visit_newtype_struct(self)
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
            option unit unit_struct seq tuple tuple_struct map struct enum identifier
            ignored_any
        }
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::binary;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Field<T: super::ByteField>(#[serde(with = "super")] T);

    #[test]
    fn json_stores_lowercase_hex() {
        let bytes: Vec<u8> = (0..=255).collect();
        let json = serde_json::to_string(&Field(bytes.clone())).unwrap();
        let stored: String = serde_json::from_str(&json).unwrap();
        assert_eq!(stored.len(), 2 * bytes.len());
        assert!(stored.starts_with("000102") && stored.ends_with("fdfeff"), "{stored}");
        assert_eq!(serde_json::from_str::<Field<Vec<u8>>>(&json).unwrap(), Field(bytes));
    }

    #[test]
    fn binary_stores_the_bytes() {
        let array = Field([0xab; 32]);
        let stored = binary::to_bytes(&array).unwrap();
        assert_eq!(stored, [0xab; 32]);
        assert_eq!(binary::from_bytes::<Field<[u8; 32]>>(&stored).unwrap(), array);
        assert_eq!(binary::from_borrowed_bytes::<Field<[u8; 32]>>(&stored).unwrap(), array);

        let vec = Field(vec![1, 2, 3]);
        assert_eq!(binary::to_bytes(&vec).unwrap(), [1, 2, 3]);
        assert_eq!(binary::from_bytes::<Field<Vec<u8>>>(&[1, 2, 3]).unwrap(), vec);
        assert_eq!(binary::from_borrowed_bytes::<Field<Vec<u8>>>(&[1, 2, 3]).unwrap(), vec);
    }

    #[test]
    fn rejects_odd_length_and_non_hex() {
        for json in ["\"abc\"", "\"zz\"", "\"0g\"", "[1,2]"] {
            assert!(serde_json::from_str::<Field<Vec<u8>>>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn wrong_type_names_what_is_expected() {
        let error = serde_json::from_str::<Field<Vec<u8>>>("[1,2]").unwrap_err().to_string();
        assert!(error.contains("expected a hex string or a byte string"), "{error}");
    }

    #[test]
    fn boxed_arrays_store_their_bytes() {
        let boxed = Field(Box::new([0xab; 32]));
        let json = serde_json::to_string(&boxed).unwrap();
        assert_eq!(json, format!("\"{}\"", "ab".repeat(32)));
        assert_eq!(serde_json::from_str::<Field<Box<[u8; 32]>>>(&json).unwrap(), boxed);

        let stored = binary::to_bytes(&boxed).unwrap();
        assert_eq!(stored, [0xab; 32]);
        assert_eq!(binary::from_bytes::<Field<Box<[u8; 32]>>>(&stored).unwrap(), boxed);
    }

    /// An array, inline or boxed, refuses another length and names the one it holds.
    #[test]
    fn arrays_reject_another_length() {
        let expected = "invalid length 31, expected 32 bytes";
        let json = serde_json::to_string(&Field(vec![0u8; 31])).unwrap();
        let error = serde_json::from_str::<Field<[u8; 32]>>(&json).unwrap_err().to_string();
        assert!(error.starts_with(expected), "{error}");
        let error = serde_json::from_str::<Field<Box<[u8; 32]>>>(&json).unwrap_err().to_string();
        assert!(error.starts_with(expected), "{error}");

        for len in [31, 33] {
            let expected = format!("invalid length {len}, expected 32 bytes");
            let stored = vec![0; len];
            for error in [
                binary::from_bytes::<Field<[u8; 32]>>(&stored).unwrap_err(),
                binary::from_borrowed_bytes::<Field<[u8; 32]>>(&stored).unwrap_err(),
                binary::from_bytes::<Field<Box<[u8; 32]>>>(&stored).unwrap_err(),
                binary::from_borrowed_bytes::<Field<Box<[u8; 32]>>>(&stored).unwrap_err(),
            ] {
                assert_eq!(error.to_string(), expected);
            }
        }
    }
}
