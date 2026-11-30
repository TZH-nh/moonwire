///|
/// Errors raised by cryptographic operations and key/encoding parsers.
#derive(Debug, Eq)
pub(all) suberror CryptoError {
  InvalidKeyLength(expected~ : Int32, actual~ : Int32)
  InvalidNonceLength(expected~ : Int32, actual~ : Int32)
  InvalidOutputLength(actual~ : Int32)
  AuthenticationFailed
  LowOrderPoint
  InvalidHex(String)
  InvalidBase64(String)
}
