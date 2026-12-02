use std::io::{Read, Write};
use std::path::Path;

use age::secrecy::SecretString;
use anyhow::{bail, Context, Result};
use berth_core::manifest::OffsiteConfig;
use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE, HOST};
use sha2::{Digest, Sha256};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// Encrypt bytes (e.g. `.env` content) using pure-Rust `age` scrypt passphrase encryption (ASCII armored).
pub fn encrypt_age_passphrase(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.trim().is_empty() {
        bail!("off-site .env encryption passphrase cannot be empty");
    }
    let encryptor =
        age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_string()));
    let mut encrypted = Vec::new();
    let armor =
        age::armor::ArmoredWriter::wrap_output(&mut encrypted, age::armor::Format::AsciiArmor)?;
    let mut writer = encryptor.wrap_output(armor)?;
    writer.write_all(plaintext)?;
    writer.finish().and_then(|a| a.finish())?;
    Ok(encrypted)
}

/// Decrypt `age` passphrase-encrypted bytes (handles both armored and binary format).
pub fn decrypt_age_passphrase(ciphertext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let reader = age::armor::ArmoredReader::new(ciphertext);
    let decryptor = age::Decryptor::new(reader).context("invalid age ciphertext")?;
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_string()));
    let mut out = Vec::new();
    let mut plain = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .context("failed to decrypt age payload (wrong passphrase?)")?;
    plain.read_to_end(&mut out)?;
    Ok(out)
}

/// Minimal, zero-bloat S3-compatible client using AWS Signature V4 over `reqwest`.
/// Works with AWS S3, Cloudflare R2, Backblaze B2, MinIO, Garage, and SeaweedFS S3.
pub struct S3Client {
    http: reqwest::Client,
    cfg: OffsiteConfig,
    access_key: String,
    secret_key: String,
}

#[derive(Debug, Clone)]
pub struct S3ObjectInfo {
    pub key: String,
    pub size: u64,
    pub last_modified: String,
}

impl S3Client {
    pub fn new(cfg: OffsiteConfig) -> Result<Self> {
        let access_key = resolve_secret_opt(cfg.access_key.as_deref())
            .context("offsite S3 accessKey is not configured")?;
        let secret_key = resolve_secret_opt(cfg.secret_key.as_deref())
            .context("offsite S3 secretKey is not configured")?;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(300))
            .build()?;
        Ok(Self {
            http,
            cfg,
            access_key,
            secret_key,
        })
    }

    fn full_key(&self, rel: &str) -> String {
        let p = self.cfg.prefix.trim_matches('/');
        let r = rel.trim_start_matches('/');
        if p.is_empty() {
            r.to_string()
        } else {
            format!("{}/{}", p, r)
        }
    }

    fn build_url(&self, object_key: Option<&str>, query: &[(&str, &str)]) -> Result<Url> {
        let base = self.cfg.endpoint.trim_end_matches('/');
        let raw = if self.cfg.path_style {
            match object_key {
                Some(k) if !k.is_empty() => format!("{}/{}/{}", base, self.cfg.bucket, k),
                _ => format!("{}/{}", base, self.cfg.bucket),
            }
        } else {
            let parsed = Url::parse(base)?;
            let host = parsed.host_str().context("invalid S3 endpoint host")?;
            let port_part = parsed.port().map(|p| format!(":{}", p)).unwrap_or_default();
            match object_key {
                Some(k) if !k.is_empty() => {
                    format!(
                        "{}://{}.{}{}/{}",
                        parsed.scheme(),
                        self.cfg.bucket,
                        host,
                        port_part,
                        k
                    )
                }
                _ => format!(
                    "{}://{}.{}{}/",
                    parsed.scheme(),
                    self.cfg.bucket,
                    host,
                    port_part
                ),
            }
        };
        let mut url = Url::parse(&raw)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn sign_request(
        &self,
        method: &str,
        url: &Url,
        payload_hash: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<HeaderMap> {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let host = match url.port() {
            Some(p) => format!("{}:{}", url.host_str().unwrap_or(""), p),
            None => url.host_str().unwrap_or("").to_string(),
        };

        let mut canonical_headers: Vec<(String, String)> = vec![
            ("host".into(), host.clone()),
            ("x-amz-content-sha256".into(), payload_hash.to_string()),
            ("x-amz-date".into(), amz_date.clone()),
        ];
        for (k, v) in extra_headers {
            canonical_headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
        }
        canonical_headers.sort_by(|a, b| a.0.cmp(&b.0));

        let signed_headers = canonical_headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let canonical_header_block: String = canonical_headers
            .iter()
            .map(|(k, v)| format!("{}:{}\n", k, v))
            .collect();

        // Canonical query string sorted by key
        let mut qpairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (aws_uri_encode(&k), aws_uri_encode(&v)))
            .collect();
        qpairs.sort();
        let canonical_query = qpairs
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("&");

        let canonical_uri = url.path();
        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method,
            canonical_uri,
            canonical_query,
            canonical_header_block,
            signed_headers,
            payload_hash
        );

        let scope = format!("{}/{}/s3/aws4_request", date_stamp, self.cfg.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date,
            scope,
            sha256_hex(canonical_request.as_bytes())
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.cfg.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key, scope, signed_headers, signature
        );

        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_str(&host)?);
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&amz_date)?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(payload_hash)?,
        );
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&auth)?);
        for (k, v) in extra_headers {
            headers.insert(
                HeaderName::from_bytes(k.as_bytes())?,
                HeaderValue::from_str(v)?,
            );
        }
        Ok(headers)
    }

    pub async fn put_bytes(&self, rel_key: &str, bytes: Vec<u8>) -> Result<()> {
        let key = self.full_key(rel_key);
        let url = self.build_url(Some(&key), &[])?;
        let hash = sha256_hex(&bytes);
        let headers = self.sign_request(
            "PUT",
            &url,
            &hash,
            &[("content-type", "application/octet-stream")],
        )?;
        let resp = self
            .http
            .put(url)
            .headers(headers)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 PUT {} failed ({}): {}", key, status, text);
        }
        Ok(())
    }

    pub async fn put_file(&self, rel_key: &str, path: &Path) -> Result<()> {
        let data = tokio::fs::read(path).await?;
        self.put_bytes(rel_key, data).await
    }

    pub async fn get_bytes(&self, rel_key: &str) -> Result<Vec<u8>> {
        let key = self.full_key(rel_key);
        let url = self.build_url(Some(&key), &[])?;
        let hash = sha256_hex(b"");
        let headers = self.sign_request("GET", &url, &hash, &[])?;
        let resp = self.http.get(url).headers(headers).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 GET {} failed ({}): {}", key, status, text);
        }
        Ok(resp.bytes().await?.to_vec())
    }

    pub async fn delete(&self, rel_key: &str) -> Result<()> {
        let key = self.full_key(rel_key);
        let url = self.build_url(Some(&key), &[])?;
        let hash = sha256_hex(b"");
        let headers = self.sign_request("DELETE", &url, &hash, &[])?;
        let resp = self.http.delete(url).headers(headers).send().await?;
        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 DELETE {} failed ({}): {}", key, status, text);
        }
        Ok(())
    }

    pub async fn list(&self, rel_prefix: &str) -> Result<Vec<S3ObjectInfo>> {
        let full_prefix = self.full_key(rel_prefix);
        let url = self.build_url(None, &[("list-type", "2"), ("prefix", &full_prefix)])?;
        let hash = sha256_hex(b"");
        let headers = self.sign_request("GET", &url, &hash, &[])?;
        let resp = self.http.get(url).headers(headers).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 ListObjectsV2 failed ({}): {}", status, text);
        }
        let xml = resp.text().await?;
        parse_list_objects_xml(&xml)
    }

    /// Smoke-test off-site bucket permissions: write -> list -> read -> verify -> delete.
    pub async fn test_connection(&self) -> Result<()> {
        let probe_key = format!("_berth-probe-{}.txt", Utc::now().timestamp_millis());
        let payload = b"berth-deploy-tools-s3-probe".to_vec();
        self.put_bytes(&probe_key, payload.clone()).await?;
        let items = self.list("_berth-probe-").await?;
        if !items.iter().any(|o| o.key.ends_with(&probe_key)) {
            let _ = self.delete(&probe_key).await;
            bail!("S3 probe uploaded but not returned by ListObjectsV2");
        }
        let got = self.get_bytes(&probe_key).await?;
        self.delete(&probe_key).await?;
        if got != payload {
            bail!("S3 probe readback mismatch");
        }
        Ok(())
    }

    /// Prune remote objects matching `rel_prefix` + `name_prefix` keeping the newest `keep` lexicographically.
    pub async fn prune_prefix(
        &self,
        rel_prefix: &str,
        name_prefix: &str,
        keep: usize,
    ) -> Result<usize> {
        let mut objs: Vec<S3ObjectInfo> = self
            .list(rel_prefix)
            .await?
            .into_iter()
            .filter(|o| {
                o.key
                    .rsplit('/')
                    .next()
                    .map(|f| f.starts_with(name_prefix))
                    .unwrap_or(false)
            })
            .collect();
        objs.sort_by(|a, b| a.key.cmp(&b.key));
        let mut deleted = 0;
        if objs.len() > keep {
            let prefix_strip = self.cfg.prefix.trim_matches('/');
            for old in &objs[..objs.len() - keep] {
                let rel = if !prefix_strip.is_empty() {
                    old.key
                        .strip_prefix(&format!("{}/", prefix_strip))
                        .unwrap_or(&old.key)
                } else {
                    &old.key
                };
                self.delete(rel).await?;
                deleted += 1;
            }
        }
        Ok(deleted)
    }
}

fn resolve_secret_opt(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(env_name) = s.strip_prefix("env:") {
        return std::env::var(env_name).ok().filter(|v| !v.is_empty());
    }
    Some(s.to_string())
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn aws_uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            other => out.push_str(&format!("%{:02X}", other)),
        }
    }
    out
}

fn parse_list_objects_xml(xml: &str) -> Result<Vec<S3ObjectInfo>> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut items = Vec::new();
    let mut in_contents = false;
    let mut current_tag = String::new();
    let mut cur_key = String::new();
    let mut cur_size = 0u64;
    let mut cur_mod = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "Contents" {
                    in_contents = true;
                    cur_key.clear();
                    cur_size = 0;
                    cur_mod.clear();
                } else if in_contents {
                    current_tag = tag;
                }
            }
            Ok(Event::Text(e)) => {
                if in_contents {
                    let txt = e.unescape().unwrap_or_default().to_string();
                    match current_tag.as_str() {
                        "Key" => cur_key.push_str(&txt),
                        "Size" => cur_size = txt.trim().parse().unwrap_or(0),
                        "LastModified" => cur_mod.push_str(&txt),
                        _ => {}
                    }
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "Contents" {
                    if !cur_key.is_empty() {
                        items.push(S3ObjectInfo {
                            key: cur_key.clone(),
                            size: cur_size,
                            last_modified: cur_mod.clone(),
                        });
                    }
                    in_contents = false;
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("failed to parse S3 XML response: {}", e),
            _ => {}
        }
        buf.clear();
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn age_encrypt_decrypt_roundtrip() {
        let plain = b"DOMAIN=app.mysite.dev\nPOSTGRES_PASSWORD=supersecretvalue123\n";
        let ct = encrypt_age_passphrase(plain, "correct-horse-battery-staple").unwrap();
        let ct_str = String::from_utf8(ct.clone()).unwrap();
        assert!(ct_str.contains("BEGIN AGE ENCRYPTED FILE"));
        let pt = decrypt_age_passphrase(&ct, "correct-horse-battery-staple").unwrap();
        assert_eq!(pt, plain);
        assert!(decrypt_age_passphrase(&ct, "wrong-passphrase").is_err());
    }

    #[test]
    fn parses_s3_list_objects_v2_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult>
          <Contents><Key>demo/db-20261202-030000.dump</Key><LastModified>2026-12-02T03:00:00Z</LastModified><Size>12345</Size></Contents>
          <Contents><Key>demo/env.age</Key><LastModified>2026-12-02T03:00:05Z</LastModified><Size>512</Size></Contents>
        </ListBucketResult>"#;
        let items = parse_list_objects_xml(xml).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].key, "demo/db-20261202-030000.dump");
        assert_eq!(items[0].size, 12345);
    }
}
