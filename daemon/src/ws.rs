use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

const ALERTS_PATH: &str = "/alerts";

/// Starts the WebSocket server streaming JSON drift alerts on `ws://<addr>/alerts`.
pub async fn serve_alerts(addr: SocketAddr, tx: broadcast::Sender<String>) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind WebSocket server on {addr}"))?;

    info!(url = %format!("ws://{addr}{ALERTS_PATH}"), "WebSocket alert stream listening");

    loop {
        let (stream, peer) = listener.accept().await?;
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, peer, tx).await {
                debug!(%peer, error = %err, "WebSocket client closed");
            }
        });
    }
}

async fn handle_client(
    stream: TcpStream,
    peer: SocketAddr,
    tx: broadcast::Sender<String>,
) -> Result<()> {
    let callback = |req: &Request, resp: Response| -> std::result::Result<Response, ErrorResponse> {
        if req.uri().path() != ALERTS_PATH {
            let mut err_resp = ErrorResponse::new(Some(format!(
                "Not found: connect to {ALERTS_PATH} to subscribe to alerts"
            )));
            *err_resp.status_mut() = StatusCode::NOT_FOUND;
            return Err(err_resp);
        }
        Ok(resp)
    };

    let ws_stream = accept_hdr_async(stream, callback)
        .await
        .context("WebSocket handshake failed")?;

    info!(%peer, path = ALERTS_PATH, "WebSocket client connected");
    let (mut sender, mut receiver) = ws_stream.split();
    let mut rx = tx.subscribe();

    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(payload) => {
                        if sender.send(Message::Text(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(%peer, skipped, "WebSocket client lagged behind alert stream");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Ping(data))) => {
                        if sender.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    Ok(())
}
