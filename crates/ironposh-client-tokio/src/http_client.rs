use anyhow::Context;
use ironposh_async::HttpClient;
use ironposh_client_core::connector::{
    auth_sequence::SspiAuthSequence,
    authenticator::SecContextMaybeInit,
    conntion_pool::TrySend,
    conntion_pool::{ConnectionId, SecContextInited},
    http::HttpRequestAction,
    http::{HttpBody, HttpRequest, HttpResponse, HttpResponseTargeted, Method},
    NetworkProtocol, NetworkRequest,
};
use reqwest::Client;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, instrument};

pub struct ReqwestHttpClient {
    clients_by_conn: Mutex<HashMap<u32, reqwest::Client>>,
}

impl ReqwestHttpClient {
    pub fn new() -> Self {
        info!(
            connect_timeout_secs = 30,
            read_timeout_secs = 60,
            "initializing ReqwestHttpClient with native-tls"
        );
        Self {
            clients_by_conn: Mutex::new(HashMap::new()),
        }
    }

    fn build_client() -> Client {
        reqwest::Client::builder()
            .use_native_tls()
            // IMPORTANT: keep each logical `ConnectionId` on its own reqwest client to
            // reduce the chance of SSPI contexts being mixed across TCP connections.
            .pool_max_idle_per_host(1)
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(60))
            .build()
            .expect("Failed to build reqwest client")
    }

    fn client_for_conn(&self, conn_id: ConnectionId) -> Client {
        let mut clients = self
            .clients_by_conn
            .lock()
            .expect("ReqwestHttpClient.clients_by_conn mutex poisoned");

        clients
            .entry(conn_id.inner())
            .or_insert_with(Self::build_client)
            .clone()
    }
}

impl ReqwestHttpClient {
    async fn send_with_client(
        client: Client,
        request: HttpRequest,
    ) -> anyhow::Result<HttpResponse> {
        tracing::info!(
            method = ?request.method,
            url = %request.url,
            headers_count = request.headers.len(),
            body_length = request.body.as_ref().map_or(0, HttpBody::len),
            "Starting HTTP request"
        );

        let mut req_builder = match request.method {
            Method::Get => client.get(&request.url),
            Method::Post => client.post(&request.url),
            Method::Put => client.put(&request.url),
            Method::Delete => client.delete(&request.url),
        };

        // Add headers
        for (key, value) in &request.headers {
            req_builder = req_builder.header(key, value);
        }

        // Add body if present
        if let Some(body) = &request.body {
            match body {
                HttpBody::Encrypted(bytes) => {
                    debug!(body_length = bytes.len(), "sending encrypted body as bytes");
                    req_builder = req_builder.body(bytes.clone());
                }
                _ => {
                    req_builder = req_builder.body(body.as_str()?.to_string());
                }
            }
        }

        tracing::info!("Sending HTTP request to server");
        let response = req_builder
            .send()
            .await
            .context("Failed to send HTTP request")?;

        let status_code = response.status().as_u16();
        tracing::info!(status_code, "Received HTTP response");

        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();

        // Determine body type from Content-Type header
        let content_type = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.to_lowercase())
            .unwrap_or_default();

        tracing::info!("Reading response body");
        let body = if content_type.contains("multipart/encrypted") {
            debug!("reading encrypted response as binary data");
            let bytes = response
                .bytes()
                .await
                .context("Failed to read binary response body")?;
            HttpBody::Encrypted(bytes.to_vec())
        } else if content_type.contains("application/soap+xml") {
            debug!("reading XML response as text");
            let text = response
                .text()
                .await
                .context("Failed to read XML response body")?;
            HttpBody::Xml(text)
        } else {
            debug!("reading response as text");
            let text = response
                .text()
                .await
                .context("Failed to read text response body")?;
            HttpBody::Text(text)
        };

        tracing::info!(
            body_length = body.len(),
            "HTTP request completed successfully"
        );

        Ok(HttpResponse {
            status_code,
            headers,
            body,
        })
    }
}

impl HttpClient for ReqwestHttpClient {
    #[instrument(name = "http_request", level = "debug", skip(self, try_send))]
    async fn send_request(&self, try_send: TrySend) -> anyhow::Result<HttpResponseTargeted> {
        match try_send {
            // === Simple path: already have an idle, encrypted channel ===
            TrySend::JustSend { request, conn_id } => {
                info!(conn_id = conn_id.inner(), "sending on existing connection");
                let client = self.client_for_conn(conn_id);
                let resp = Self::send_with_client(client, request).await?;
                // No provider attached on steady-state sends
                Ok(HttpResponseTargeted::new(resp, conn_id, None))
            }

            // === Auth path: drive the per-connection FSM, then send first sealed request ===
            TrySend::AuthNeeded { mut auth_sequence } => {
                info!("starting authentication sequence");
                let mut auth_response: Option<HttpResponse> = None;

                loop {
                    // 1) Initialize security context
                    let (seq, mut holder) = auth_sequence.prepare();
                    let init =
                        match seq.try_init_sec_context(auth_response.as_ref(), &mut holder)? {
                            SecContextMaybeInit::Initialized(sec) => sec,
                            SecContextMaybeInit::RunGenerator {
                                mut packet,
                                mut generator_holder,
                            } => {
                                info!("running generator for KDC communication");
                                loop {
                                    let kdc_resp = send_kdc_packet_async(packet)
                                        .await
                                        .context(
                                            "failed to send packet to KDC during authentication",
                                        )?;
                                    match SspiAuthSequence::resume(generator_holder, kdc_resp)? {
                                        SecContextMaybeInit::RunGenerator {
                                            packet: p2,
                                            generator_holder: g2,
                                        } => {
                                            packet = p2;
                                            generator_holder = g2;
                                        }
                                        SecContextMaybeInit::Initialized(sec) => break sec,
                                    }
                                }
                            }
                        };

                    // 2) Process initialized context → either Continue (send another token) or Done
                    match auth_sequence.process_sec_ctx_init(&init)? {
                        SecContextInited::Continue { request, sequence } => {
                            info!("continuing authentication sequence");
                            let HttpRequestAction {
                                connection_id,
                                request,
                            } = request;
                            let client = self.client_for_conn(connection_id);
                            let resp = Self::send_with_client(client, request).await?;
                            auth_response = Some(resp);
                            auth_sequence = sequence;
                        }

                        SecContextInited::SendRequest {
                            request,
                            authenticated_http_channel_cert,
                        } => {
                            info!(
                                "authentication sequence complete, sending final encrypted request"
                            );
                            let HttpRequestAction {
                                connection_id,
                                request,
                            } = request;

                            // Send the final (sealed) request
                            let client = self.client_for_conn(connection_id);
                            let resp = Self::send_with_client(client, request).await?;

                            // Return targeted response WITH the provider attached
                            info!("authentication sequence successful");
                            return Ok(HttpResponseTargeted::new(
                                resp,
                                connection_id,
                                Some(authenticated_http_channel_cert),
                            ));
                        }
                    }
                }
            }
        }
    }
}

/// Send a network packet to the Kerberos KDC and return the response (async).
#[instrument(
    name = "kerberos.send_packet_async",
    level = "info",
    skip(packet),
    fields(protocol = ?packet.protocol, url = %packet.url, data_len = packet.data.len()),
    err
)]
async fn send_kdc_packet_async(packet: NetworkRequest) -> anyhow::Result<Vec<u8>> {
    match packet.protocol {
        NetworkProtocol::Tcp => send_kdc_tcp_async(packet).await,
        other => Err(anyhow::anyhow!("{other:?} protocol not implemented for KDC")),
    }
}

/// Send a packet via TCP to the Kerberos KDC (async equivalent of sync `send_tcp_packet`).
#[instrument(
    name = "kerberos.tcp_async",
    level = "info",
    skip(packet),
    fields(host = packet.url.host_str(), port = packet.url.port()),
    err
)]
async fn send_kdc_tcp_async(packet: NetworkRequest) -> anyhow::Result<Vec<u8>> {
    let host = packet
        .url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Missing host in KDC URL"))?;
    let port = packet
        .url
        .port()
        .ok_or_else(|| anyhow::anyhow!("Missing port in KDC URL"))?;

    info!("establishing async TCP connection to KDC");

    let mut stream = tokio::net::TcpStream::connect((host, port))
        .await
        .context("failed to establish TCP connection to KDC")?;

    stream
        .write_all(&packet.data)
        .await
        .context("failed to write packet data to KDC")?;

    stream
        .flush()
        .await
        .context("failed to flush TCP stream to KDC")?;

    info!("packet sent, waiting for KDC response");

    // Read the response length (4 bytes, big-endian)
    let response_len = stream
        .read_u32()
        .await
        .context("failed to read response length from KDC")? as usize;

    // Read the response data, including the length prefix
    let mut response_data = vec![0u8; response_len + 4];
    response_data[..4].copy_from_slice(&(response_len as u32).to_be_bytes());

    stream
        .read_exact(&mut response_data[4..])
        .await
        .context("failed to read response data from KDC")?;

    info!(
        response_len = response_data.len(),
        "received response from KDC"
    );

    Ok(response_data)
}
