use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use berth_core::rpc::{ClientFrame, RpcEvent, RpcRequest, RpcResponse, ServerFrame};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

static NEXT_REQ_ID: AtomicU64 = AtomicU64::new(1);

/// Async NDJSON Unix-socket RPC client used by both CLI commands and the Ratatui TUI.
pub struct DaemonClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

impl DaemonClient {
    pub async fn connect(socket_path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(socket_path).await.with_context(|| {
            format!(
                "could not connect to berth-deploy daemon at {} (is berth-deploy-tools.service running?)",
                socket_path.display()
            )
        })?;
        let (read_half, write_half) = stream.into_split();
        Ok(Self {
            reader: BufReader::new(read_half),
            writer: write_half,
        })
    }

    /// Send a request and wait for its matching response (ignoring any interleaved events).
    pub async fn call(&mut self, request: RpcRequest) -> Result<RpcResponse> {
        let id = self.send(request).await?;
        loop {
            match self.next_frame().await? {
                Some(ServerFrame::Response {
                    id: resp_id,
                    result,
                }) if resp_id == id => {
                    return result.map_err(|e| anyhow::anyhow!(e));
                }
                Some(ServerFrame::Event(_)) => continue,
                Some(ServerFrame::Response { .. }) => continue,
                None => bail!("daemon closed connection before replying"),
            }
        }
    }

    pub async fn send(&mut self, request: RpcRequest) -> Result<u64> {
        let id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
        let frame = ClientFrame { id, request };
        let mut line = serde_json::to_string(&frame)?;
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(id)
    }

    pub async fn next_frame(&mut self) -> Result<Option<ServerFrame>> {
        let mut buf = String::new();
        let n = self.reader.read_line(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        let frame: ServerFrame = serde_json::from_str(buf.trim_end())?;
        Ok(Some(frame))
    }

    /// Stream events from a subscribed connection until callback returns false or EOF.
    pub async fn stream_events<F>(&mut self, mut on_event: F) -> Result<()>
    where
        F: FnMut(RpcEvent) -> bool,
    {
        while let Some(frame) = self.next_frame().await? {
            if let ServerFrame::Event(ev) = frame {
                if !on_event(ev) {
                    break;
                }
            }
        }
        Ok(())
    }
}
