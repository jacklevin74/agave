//! X1 gap 8 (`enable_mlkem_hybrid_kex`): real QUIC (quinn) connections with
//! the validator's TLS configuration, with the process-wide switch off and
//! on. Its own test binary: the switch is process-wide.
#![cfg(feature = "agave-unstable-api")]

use {
    quinn::{
        ClientConfig, Endpoint, ServerConfig,
        crypto::rustls::{QuicClientConfig, QuicServerConfig},
    },
    solana_keypair::Keypair,
    solana_signer::Signer,
    solana_tls_utils::{
        get_remote_pubkey, new_dummy_x509_certificate, tls_client_config_builder,
        tls_server_config_builder,
        x1_hybrid_kex::{num_hybrid_handshakes, set_enabled},
    },
    std::sync::Arc,
};

fn endpoints() -> (Endpoint, Endpoint, Keypair, Keypair) {
    let server_keypair = Keypair::new();
    let (cert, key) = new_dummy_x509_certificate(&server_keypair);
    let mut tls = tls_server_config_builder()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tls.alpn_protocols = vec![b"x1-test".to_vec()];
    let server_config =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let server = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();

    let client_keypair = Keypair::new();
    let (cert, key) = new_dummy_x509_certificate(&client_keypair);
    let mut tls = tls_client_config_builder()
        .with_client_auth_cert(vec![cert], key)
        .unwrap();
    tls.alpn_protocols = vec![b"x1-test".to_vec()];
    let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    (server, client, server_keypair, client_keypair)
}

/// One connection: the identities check out and a stream goes through.
async fn connect_and_echo(server: &Endpoint, client: &Endpoint, ids: (&Keypair, &Keypair)) {
    let addr = server.local_addr().unwrap();
    let accept = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        assert_eq!(get_remote_pubkey(&connection), Some(ids.1.pubkey()));
        let mut stream = connection.accept_uni().await.unwrap();
        let data = stream.read_to_end(1 << 16).await.unwrap();
        connection.close(0u32.into(), b"done");
        data
    };
    let connect = async {
        let connection = client.connect(addr, "localhost").unwrap().await.unwrap();
        assert_eq!(get_remote_pubkey(&connection), Some(ids.0.pubkey()));
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(&[7u8; 5000]).await.unwrap();
        stream.finish().unwrap();
        connection.closed().await;
    };
    let (data, ()) = tokio::join!(accept, connect);
    assert_eq!(data, vec![7u8; 5000]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_connections_use_x25519mlkem768_only_when_enabled() {
    let (server, client, server_keypair, client_keypair) = endpoints();
    let ids = (&server_keypair, &client_keypair);

    // Off (the default): X25519, as upstream.
    let before = num_hybrid_handshakes();
    connect_and_echo(&server, &client, ids).await;
    assert_eq!(num_hybrid_handshakes(), before);

    // On: both sides complete X25519MLKEM768 (the ClientHello takes two
    // Initial packets), and the connection works as before.
    set_enabled(true);
    for _ in 0..3 {
        let before = num_hybrid_handshakes();
        connect_and_echo(&server, &client, ids).await;
        let after = num_hybrid_handshakes();
        assert_eq!(after.0, before.0 + 1, "client hybrid handshakes");
        assert_eq!(after.1, before.1 + 1, "server hybrid handshakes");
    }

    // Off again: X25519.
    set_enabled(false);
    let before = num_hybrid_handshakes();
    connect_and_echo(&server, &client, ids).await;
    assert_eq!(num_hybrid_handshakes(), before);
}
