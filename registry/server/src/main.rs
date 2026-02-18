use shared::protocol::{AgentRegistryResponse, AgentRequestBody};
use uuid::Uuid;
use zmq::Context;

fn main() {
    let ctx = Context::new();
    let socket = ctx.socket(zmq::REP).expect("REP socket");
    socket.bind("tcp://*:5555").expect("bind failed");

    println!("Server listening on tcp://*:5555");

    loop {
        let msg = socket.recv_string(0).expect("recv").unwrap();

        let request: AgentRequestBody = match serde_json::from_str(&msg) {
            Ok(r) => r,
            Err(e) => {
                socket
                    .send(
                        format!(r#"{{"status":"error","message":"{}"}}"#, e).as_bytes(),
                        0,
                    )
                    .unwrap();
                continue;
            }
        };

        // Registry logic
        let uuid = request.id.uuid;
        let cert_pem = generate_attestation_cert(&request);

        send_registry_response(&socket, cert_pem, uuid);
    }
}

fn send_registry_response(socket: &zmq::Socket, cert_pem: String, uuid: Uuid) {
    let response = AgentRegistryResponse {
        attestation_certificate: cert_pem,
        created_at: chrono::Utc::now().to_rfc3339(),
        registry_url: "https://registry.viewagents.ai".into(),
        status: "registered".into(),
        uuid,
        version: "1.0.0".into(),
    };

    let json = serde_json::to_string(&response).expect("failed to serialize AgentRegistryResponse");

    socket
        .send(json.as_bytes(), 0)
        .expect("failed to send ZMQ reply");
}

pub fn generate_attestation_cert(_request: &AgentRequestBody) -> String {
    r#"-----BEGIN CERTIFICATE-----
one piece the goat
-----END CERTIFICATE-----"#
        .to_string()
}
