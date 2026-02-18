use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentRequestBody {
    pub capabilities: Vec<String>,
    pub id: AgentId,
    pub public_key: String,
    pub version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentId {
    pub deployed_by: String,
    pub group_id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub agent_type: String,
    pub uuid: Uuid,
}

#[derive(Serialize, Deserialize)]
pub struct AgentRegistryResponse {
    pub attestation_certificate: String,
    pub created_at: String,
    pub registry_url: String,
    pub status: String,
    pub uuid: Uuid,
    pub version: String,
}
