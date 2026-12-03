use std::cmp;
use std::convert::TryInto;
use std::io::prelude::*;
use std::io::SeekFrom;
use std::num::NonZeroU32;

use bincode::Options;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{decrypt as openssl_decrypt, Cipher, Crypter, Mode};
use ring::pbkdf2;

static PBKDF2_ALG: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA1;

use super::header::{EncryptedDmgHeader, KeyPointer, PasswordRecord};
use crate::{Error, Result, Verbosity};

// how can i use macro from super?
macro_rules! printDebug {
    ($self:ident, $($arg:tt)*) => ({
        if $self.verbosity == Verbosity::Debug {
            println!($($arg)*);
        }
    })
}

/// Reader to read from encrypted DMGs
///
/// Use this to transparently read from encrypted DMGs.
/// Support AES-128 and AES-256 encryption.
///
/// See `main.rs` for a real-world example.
pub struct EncryptedDmgReader<R> {
    header: EncryptedDmgHeader,
    aes_key: Vec<u8>,
    hmacsha1_key: Vec<u8>,
    reader: R,
    block_cipher: Cipher,
    chunk_size: usize,
    data_size: usize,
    cur_pos: usize,
    pub verbosity: Verbosity,
}

impl<R> EncryptedDmgReader<R>
where
    R: Read + Seek,
{
    /// Create a `EncryptedDmgReader` instance from a seekable byte stream
    ///
    /// # Arguments
    ///
    /// * `input` - A seekable reader
    /// * `password` - Password for decryption
    /// * `verbosity` - Verbosity for debugging
    ///
    /// # Example
    ///
    /// ```
    /// use std::fs::File;
    /// use dmgwiz::{EncryptedDmgReader, Verbosity};
    ///
    /// let input = File::open("tests/input_aes256.dmg").unwrap();
    /// let mut reader = match EncryptedDmgReader::from_reader(input, "test123", Verbosity::None) {
    ///     Err(err) => panic!(format!("could not read input file - {}", err)),
    ///     Ok(val) => val,
    /// };
    /// ```
    pub fn from_reader(
        mut reader: R,
        password: &str,
        verbosity: Verbosity,
    ) -> Result<EncryptedDmgReader<R>> {
        let header: EncryptedDmgHeader = bincode::DefaultOptions::new()
            .with_big_endian()
            .with_fixint_encoding()
            .deserialize_from(&mut reader)
            .map_err(|err| Error::Parse(err))?;

        if verbosity == Verbosity::Debug {
            println!("header: {:#?}", header);
        }

        if header.get_signature() != "encrcdsa" {
            return Err(Error::InvalidInput("could not parse header".to_string()));
        }

        if header.version != 2 {
            return Err(Error::UnsupportedEncryption(format!(
                "unsupported header version {}",
                header.version
            )));
        }

        let cipher = match header.data_enc_key_bits {
            128 => Cipher::aes_128_cbc(),
            256 => Cipher::aes_256_cbc(),
            val => {
                return Err(Error::UnsupportedEncryption(format!(
                    "unsupported AES key size {}",
                    val
                )))
            }
        };
        if header.hmac_key_bits != 160
            || header.blocksize == 0
            || !header.blocksize.is_multiple_of(16)
        {
            return Err(Error::UnsupportedEncryption(
                "invalid HMAC key size or AES block size".into(),
            ));
        }
        let aes_len = cipher.key_len();
        let keyblob = Self::unlock(&mut reader, &header, password, aes_len + 20)?;
        Ok(EncryptedDmgReader {
            aes_key: keyblob[..aes_len].to_vec(),
            hmacsha1_key: keyblob[aes_len..aes_len + 20].to_vec(),
            reader,
            block_cipher: cipher,
            data_size: header.datasize.try_into().map_err(|_| {
                Error::InvalidInput("encrypted image exceeds addressable size".into())
            })?,
            chunk_size: header.blocksize as usize,
            header,
            cur_pos: 0,
            verbosity,
        })
    }

    /// Decrypt all data and write to output
    ///
    /// # Arguments
    ///
    /// * `output` - A seekable writer
    ///
    /// # Example
    ///
    /// ```
    /// use std::{fs::File, io::BufWriter};
    /// use dmgwiz::{EncryptedDmgReader, Verbosity};
    ///
    /// let input = File::open("tests/input_aes256.dmg").unwrap();
    /// let outfile = File::create("tests/tmp_output.dmg").unwrap();
    /// let output = BufWriter::new(outfile);
    ///
    /// let mut reader = EncryptedDmgReader::from_reader(input, "test123", Verbosity::None).unwrap();
    /// match reader.read_all(output) {
    ///     Err(err) => panic!(format!("error while decrypting: {}", err)),
    ///     Ok(bytes) => println!("done. {} bytes written", bytes),
    /// }
    /// ```
    pub fn read_all<W>(&mut self, mut output: W) -> Result<usize>
    where
        W: Write,
    {
        self.reader.seek(SeekFrom::Start(self.header.dataoffset))?;

        let mut buffer: Vec<u8> = vec![0; self.chunk_size];
        let mut chunk_no = 0;
        let mut bytes_written: usize = 0;
        loop {
            match self.reader.read(&mut buffer) {
                Err(err) => return Err(err.into()),
                Ok(0) => break,
                Ok(val) => val,
            };
            let mut data = self.decrypt_chunk(&buffer, chunk_no)?;
            if (self.data_size - bytes_written) < self.chunk_size {
                data.truncate(self.data_size - bytes_written);
            }
            bytes_written += output.write(&data)?;
            chunk_no += 1;
        }
        Ok(bytes_written)
    }

    fn unlock(
        reader: &mut R,
        header: &EncryptedDmgHeader,
        password: &str,
        keys_len: usize,
    ) -> Result<Vec<u8>> {
        let decoder = bincode::DefaultOptions::new()
            .with_big_endian()
            .with_fixint_encoding();
        let table = reader.stream_position()?;
        let end = table
            .checked_add(20 * u64::from(header.key_count))
            .ok_or_else(|| Error::InvalidInput("encrypted key table overflow".into()))?;
        if header.key_count > 1024
            || end > header.dataoffset
            || header.dataoffset > reader.seek(SeekFrom::End(0))?
        {
            return Err(Error::InvalidInput(
                "invalid encrypted key table extent".into(),
            ));
        }
        let mut failure = Error::UnsupportedEncryption("no supported password key record".into());
        for i in 0..header.key_count {
            reader.seek(SeekFrom::Start(table + 20 * u64::from(i)))?;
            let pointer: KeyPointer = decoder.deserialize_from(&mut *reader)?;
            if pointer.kind != 1 {
                continue;
            }
            if pointer.offset < end
                || pointer.offset > header.dataoffset
                || pointer.length > header.dataoffset - pointer.offset
            {
                return Err(Error::InvalidInput("invalid password record extent".into()));
            }
            reader.seek(SeekFrom::Start(pointer.offset))?;
            let mut slot = reader.by_ref().take(pointer.length);
            let record: PasswordRecord = decoder.deserialize_from(&mut slot)?;
            match Self::decrypt_keyblob(&record, &mut slot, password, keys_len) {
                Ok(keys) => return Ok(keys),
                Err(Error::InvalidPassword) => failure = Error::InvalidPassword,
                Err(err @ Error::UnsupportedEncryption(_)) => {
                    if !matches!(failure, Error::InvalidPassword) {
                        failure = err;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(failure)
    }

    fn derive_key(header: &PasswordRecord, password: &str) -> Result<Vec<u8>> {
        if header.kdf_algorithm != 103
            || header.kdf_prng_algorithm != 0
            || header.kdf_salt_len != 20
        {
            return Err(Error::UnsupportedEncryption(format!(
                "unsupported key-derivation parameters: algorithm={} prng_algorithm={} salt_len={} ",
                header.kdf_algorithm,
                header.kdf_prng_algorithm,
                header.kdf_salt_len)));
        }

        let iterations = NonZeroU32::new(header.kdf_iteration_count)
            .ok_or_else(|| Error::UnsupportedEncryption("iterations cannot be zero".to_string()))?;

        let mut derived_key = [0u8; 24];
        pbkdf2::derive(
            PBKDF2_ALG,
            iterations,
            &header.kdf_salt[..20],
            password.as_bytes(),
            &mut derived_key,
        );

        Ok(derived_key.to_vec())
    }

    fn decrypt_keyblob(
        record: &PasswordRecord,
        slot: &mut impl Read,
        password: &str,
        keys_len: usize,
    ) -> Result<Vec<u8>> {
        let wrapper = (
            record.blob_enc_algorithm,
            record.blob_enc_key_bits,
            record.blob_enc_mode,
            record.blob_enc_padding,
            record.blob_enc_iv_size,
        );
        let cipher = match wrapper {
            (17, 192, 6, 7, 8) => Cipher::des_ede3_cbc(),
            (0x80000001, 192, 6, 7, 8 | 16) => Cipher::aes_192_cbc(),
            (alg, bits, mode, padding, iv) => {
                return Err(Error::UnsupportedEncryption(format!(
                    "password key wrapper: algorithm={alg} bits={bits} mode={mode} padding={padding} iv_size={iv}"
                )))
            }
        };
        // hdiutil also writes AES wrappers with an 8-byte IV, padded to 16 with zeros.
        let mut iv = [0; 16];
        let iv_size = record.blob_enc_iv_size as usize;
        iv[..iv_size].copy_from_slice(&record.blob_enc_iv[..iv_size]);
        let blob_len = record.encrypted_keyblob_size as usize;
        let expected = ((keys_len + 5) / cipher.block_size() + 1) * cipher.block_size();
        if blob_len != expected {
            return Err(Error::InvalidInput("invalid wrapped key length".into()));
        }
        let mut encrypted = vec![0; blob_len];
        slot.read_exact(&mut encrypted)?;
        let key = Self::derive_key(record, password)?;
        let keyblob = openssl_decrypt(cipher, &key, Some(&iv[..cipher.block_size()]), &encrypted)
            .map_err(|_| Error::InvalidPassword)?;
        if keyblob.get(keys_len..) != Some(b"CKIE\0") {
            return Err(Error::InvalidPassword);
        }
        Ok(keyblob)
    }

    fn decrypt_chunk(&self, data: &[u8], chunk_no: u32) -> Result<Vec<u8>> {
        let iv: Vec<u8> = self.compute_iv(chunk_no)?;

        let mut decrypter =
            Crypter::new(self.block_cipher, Mode::Decrypt, &self.aes_key, Some(&iv))?;
        decrypter.pad(false);

        let block_size = self.block_cipher.block_size();
        let mut plaintext = vec![0; data.len() + block_size];

        let mut count = decrypter.update(data, &mut plaintext)?;
        count += decrypter.finalize(&mut plaintext[count..])?;
        plaintext.truncate(count);
        Ok(plaintext)
    }

    fn compute_iv(&self, chunk_no: u32) -> Result<Vec<u8>> {
        let key = PKey::hmac(&self.hmacsha1_key)?;
        let mut signer = Signer::new(MessageDigest::sha1(), &key)?;
        signer.update(
            &bincode::DefaultOptions::new()
                .with_big_endian()
                .with_fixint_encoding()
                .serialize(&chunk_no)
                .unwrap(),
        )?;

        match signer.sign_to_vec() {
            Err(err) => Err(err.into()),
            // TODO check if we can/should hardcode this
            // TODO check vector length befpre taking slice
            Ok(val) => Ok(val[..16].to_vec()),
        }
    }
}

impl<R: Read + Seek> std::io::Read for EncryptedDmgReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        printDebug!(
            self,
            "EncryptedDmgReader: got read with len={} cur_pos={} data_size={}",
            buf.len(),
            self.cur_pos,
            self.data_size
        );

        if self.cur_pos >= self.data_size || buf.is_empty() {
            // EOF
            return Ok(0);
        }

        // starting chunk
        let mut chunk_no = self.cur_pos / self.chunk_size;
        // offset in starting chunk
        let mut chunk_offset = self.cur_pos % self.chunk_size;
        // total bytes to read
        let mut bytes_to_read = cmp::min(buf.len(), self.data_size - self.cur_pos);
        // bytes written to buffer
        let mut bytes_written = 0;
        let mut buffer: Vec<u8> = vec![0; self.chunk_size];

        if let Err(err) = self.reader.seek(SeekFrom::Start(
            self.header.dataoffset + (self.chunk_size as u64) * (chunk_no as u64),
        )) {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, err));
        };

        while bytes_to_read > 0 {
            printDebug!(
                self,
                "chunk_no={} chunk_offset={} bytes_to_read={}",
                chunk_no,
                chunk_offset,
                bytes_to_read
            );

            if self.reader.read(&mut buffer)? == 0 {
                // reached eof of underlying reader
                return Ok(bytes_written);
            }

            let mut data = match self.decrypt_chunk(&buffer, chunk_no as u32) {
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "could not decrypt",
                    ))
                }
                Ok(val) => val,
            };
            if chunk_offset + bytes_to_read < self.chunk_size {
                data.truncate(chunk_offset + bytes_to_read);
            }

            let new_bytes = data.len() - chunk_offset;
            buf[bytes_written..bytes_written + new_bytes].copy_from_slice(&data[chunk_offset..]);
            bytes_to_read -= new_bytes;
            bytes_written += new_bytes;

            chunk_no += 1;
            chunk_offset = 0;
        }

        self.cur_pos += bytes_written;
        Ok(bytes_written)
    }
}

impl<R> std::io::Seek for EncryptedDmgReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let new_pos: i64 = match pos {
            SeekFrom::Start(val) => val as i64,
            SeekFrom::End(val) => self.data_size as i64 + val,
            SeekFrom::Current(val) => self.cur_pos as i64 + val,
        };

        if new_pos < 0 {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seeking to negative position",
            ))
        } else {
            // according to docs seeking beyond the end should not be an error hence we allow it
            printDebug!(self, "EncryptedDmgReader: seeking to {}", new_pos);
            self.cur_pos = new_pos as usize;
            Ok(self.cur_pos as u64)
        }
    }
}
