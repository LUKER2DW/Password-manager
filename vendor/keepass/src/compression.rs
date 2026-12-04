use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

pub(crate) const MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;

pub(crate) fn oversized() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "KDBX decoded data exceeds its size limit")
}

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        if in_buffer.len() > MAX_DECODED_BYTES {
            return Err(oversized());
        }
        Ok(in_buffer.to_vec())
    }
}

pub struct GZipCompression;

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        decode_gzip(in_buffer, MAX_DECODED_BYTES)
    }
}

pub(crate) fn decode_gzip(input: &[u8], limit: usize) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut decoder = GzDecoder::new(input);
    (&mut decoder).take(limit as u64).read_to_end(&mut output)?;
    if decoder.read(&mut [0u8])? != 0 {
        return Err(oversized());
    }
    Ok(output)
}

#[cfg(all(test, feature = "save_kdbx4"))]
mod tests {
    use super::*;

    #[test]
    fn a_gzip_stream_must_fit_the_decoded_budget() {
        let sample = b"Synthetic import";
        let compressed = GZipCompression.compress(sample).unwrap();
        assert_eq!(decode_gzip(&compressed, sample.len()).unwrap(), sample);
        assert_eq!(
            decode_gzip(&compressed, sample.len() - 1).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}
