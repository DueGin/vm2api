use crate::config::split_host_port;
use crate::error::ProxyError;
use bytes::Bytes;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Marker written by the CRAG child preload right after `connect()` to an OAuth token host.
/// `kin-proxy` closes that socket before dialing upstream so refresh requests never leave.
/// First byte `b'K'` (0x4b) cannot collide with a TLS handshake record (0x16).
pub const OAUTH_BLOCK_BANNER: &[u8] = b"KIN-BLOCK\n";

/// Returns `true` when `dest` targets TCP port 443.
pub fn is_oauth_block_dest(dest: &str) -> bool {
    split_host_port(dest).is_ok_and(|(_, port)| port == 443)
}

/// Minimum completion window once the first byte matches `OAUTH_BLOCK_BANNER[0]` (`b'K'`).
/// Because `0x4b` cannot be a TLS handshake record (`0x16`) or standard HTTP method, granting
/// a full 500ms completion budget avoids timing out mid-banner under load and leaking partial
/// `KIN-` bytes to port 443.
const OAUTH_BANNER_COMPLETION_MIN: Duration = Duration::from_millis(500);

/// Sniff up to `OAUTH_BLOCK_BANNER.len()` bytes on TCP/443 connections within `sniff_timeout`
/// (default 100ms).
///
/// - If exact `KIN-BLOCK\n` is read -> returns `Err(ProxyError::OAuthTokenBlocked)` (do NOT dial!).
/// - If port != 443 or timeout before first byte -> returns `Ok(Bytes::new())`.
/// - If any other prefix arrives -> returns `Ok(prefix)` for immediate replay to upstream.
pub async fn sniff_oauth_block<R: AsyncRead + Unpin>(
    reader: &mut R,
    dest: &str,
    sniff_timeout: Duration,
) -> Result<Bytes, ProxyError> {
    if !is_oauth_block_dest(dest) || sniff_timeout.is_zero() {
        return Ok(Bytes::new());
    }
    let deadline = tokio::time::Instant::now() + sniff_timeout;
    let mut buf = [0u8; OAUTH_BLOCK_BANNER.len()];

    let first_read = tokio::time::timeout_at(deadline, reader.read(&mut buf[..1])).await;
    let mut n = match first_read {
        Ok(Ok(1)) => 1usize,
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => return Ok(Bytes::new()),
    };

    if buf[0] != OAUTH_BLOCK_BANNER[0] {
        return Ok(Bytes::copy_from_slice(&buf[..n]));
    }

    let banner_deadline =
        tokio::time::Instant::now() + sniff_timeout.max(OAUTH_BANNER_COMPLETION_MIN);
    while n < OAUTH_BLOCK_BANNER.len() {
        match tokio::time::timeout_at(banner_deadline, reader.read(&mut buf[n..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                // Fail closed if we already observed `"KIN-"` on port 443 so a truncated/slow
                // preload block marker is never forwarded to upstream port 443.
                if n >= 4 && buf[..n] == OAUTH_BLOCK_BANNER[..n] {
                    return Err(ProxyError::OAuthTokenBlocked {
                        dest: dest.to_owned(),
                    });
                }
                return Ok(Bytes::copy_from_slice(&buf[..n]));
            }
            Ok(Ok(m)) => {
                n += m;
                if buf[..n] != OAUTH_BLOCK_BANNER[..n] {
                    return Ok(Bytes::copy_from_slice(&buf[..n]));
                }
            }
        }
    }

    if &buf[..n] == OAUTH_BLOCK_BANNER {
        return Err(ProxyError::OAuthTokenBlocked {
            dest: dest.to_owned(),
        });
    }
    Ok(Bytes::copy_from_slice(&buf[..n]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn fragmented_banner_after_first_byte_gets_completion_window() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            client.write_all(b"K").await.unwrap();
            // Exceeds initial 30ms sniff timeout, well inside 500ms completion window.
            tokio::time::sleep(Duration::from_millis(60)).await;
            client.write_all(b"IN-BLOCK\n").await.unwrap();
        });
        let res = sniff_oauth_block(
            &mut server,
            "platform.claude.com:443",
            Duration::from_millis(30),
        )
        .await;
        writer.await.unwrap();
        assert!(matches!(res, Err(ProxyError::OAuthTokenBlocked { .. })));
    }

    #[tokio::test]
    async fn truncated_kin_prefix_eof_fails_closed() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"KIN-").await.unwrap();
        drop(client);
        let res = sniff_oauth_block(
            &mut server,
            "platform.claude.com:443",
            Duration::from_millis(30),
        )
        .await;
        assert!(matches!(res, Err(ProxyError::OAuthTokenBlocked { .. })));
    }
}
