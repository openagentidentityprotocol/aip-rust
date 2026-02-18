use shared::protocol::{AgentId, AgentRequestBody};
use uuid::Uuid;
use zmq::Context;

fn main() {
    let ctx = Context::new();
    let socket = ctx.socket(zmq::REQ).expect("REQ socket");

    socket
        .connect("tcp://localhost:5555")
        .expect("connect failed");

    let agent_id = AgentId {
        deployed_by: "user_1".into(),
        group_id: "business_group".into(),
        name: "customer_support_agent".into(),
        agent_type: "autonomous_agent".into(),
        uuid: Uuid::new_v4(),
    };

    let request = AgentRequestBody {
        capabilities: vec![
            "read:customer_tickets".into(),
            "write:email_responses".into(),
        ],
        id: agent_id,
        public_key: "user_1_public_key".into(),
        version: "1.0.0".into(),
    };

    let reply = serde_json::to_string(&request).unwrap();
    socket.send(reply.as_bytes(), 0).unwrap();

    let reply = socket.recv_string(0).expect("recv").unwrap();
    println!("{}", reply);
}
