/**
 * VeriOps runtime contracts v1.
 * Wire shape only. Python runtime_contracts.py and its generated JSON Schema
 * are authoritative. Never authorize an action based on TypeScript types.
 * All numeric fields must be safe integers; monetary amounts are minor units.
 */
export type Digest = string;
export type Revision = string;
export type Identifier = string;
export type EvidenceKind = "ASTNodeRef" | "CrossLayerLineageTrace" | "TLSHandshakeProof" |
  "HTTPAttackReplay" | "SyscallBehavioralDiff" | "MigrationCompatibilityProof" | "TestRunArtifact";
export interface RuntimeScope {
  readonly revision: Revision;
  readonly deployment_id: Identifier;
  readonly service_id: Identifier;
  readonly tenant_id: Identifier;
}
export interface EvidenceArtifact {
  readonly kind: EvidenceKind;
  readonly artifact_sha256: Digest;
  readonly probe_id: Identifier;
  readonly revision: Revision;
}
export interface RuntimeFinding {
  readonly schema_version: 1;
  readonly scope: RuntimeScope;
  readonly finding_id: Digest;
  readonly rule_id: Identifier;
  readonly severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  readonly confidence: "DETERMINISTIC" | "HEURISTIC_UNVERIFIED";
  readonly status: "DETECTED";
  readonly evidence: readonly EvidenceArtifact[];
  readonly automatic_candidate: false;
  readonly production_approved: false;
}
export interface FileInvariantSpec {
  readonly kind: "file_invariants";
  readonly source_path: string;
  readonly source_sha256: Digest;
  readonly invariant_ids: readonly Identifier[];
}
export interface NetworkEndpoint {
  readonly host: string;
  readonly port: number;
  readonly protocol: "tcp" | "udp";
}
export interface BehavioralTwinManifest {
  readonly kind: "behavioral_twin";
  readonly default_action: "deny";
  readonly outbound: readonly NetworkEndpoint[];
  readonly read_paths: readonly string[];
  readonly write_paths: readonly string[];
  readonly executable_paths: readonly string[];
}
export interface VirtualPatchRule {
  readonly kind: "virtual_patch";
  readonly finding_id: Digest;
  readonly evidence_sha256: Digest;
  readonly method: "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS";
  readonly route: string;
  readonly action: "deny_exact_route";
}
export interface ToolPermission {
  readonly role: Identifier;
  readonly tool: Identifier;
  readonly max_records: number;
  readonly max_amount_minor: number;
  readonly approval_over_records: number;
  readonly approval_over_amount_minor: number;
}
export interface AgentToolPolicy {
  readonly kind: "agent_tool_policy";
  readonly default_action: "deny";
  readonly require_tenant_match: true;
  readonly permissions: readonly ToolPermission[];
}
export interface SynthesizedIncidentTest {
  readonly kind: "incident_test";
  readonly sanitized_trace_sha256: Digest;
  readonly source_ast_sha256: Digest;
  readonly fixture_sha256: Digest;
  readonly original_probe_id: Identifier;
  readonly fixture_scope: "synthetic";
}
export interface SLSAReleaseAttestation {
  readonly kind: "release_attestation";
  readonly subject_sha256: Digest;
  readonly sbom_sha256: Digest;
  readonly behavioral_manifest_sha256: Digest;
  readonly verification_bundle_sha256: Digest;
  readonly production_approved: false;
}
export type Payload = FileInvariantSpec | BehavioralTwinManifest | VirtualPatchRule |
  AgentToolPolicy | SynthesizedIncidentTest | SLSAReleaseAttestation;
export interface PolicyDocument {
  readonly schema_version: 1;
  readonly key_id: Identifier;
  readonly policy_id: Identifier;
  readonly generation: number;
  readonly issued_at: number;
  readonly expires_at: number;
  readonly scope: RuntimeScope;
  readonly payload: Payload;
}
export interface SignedPolicy {
  readonly document: PolicyDocument;
  readonly document_sha256: Digest;
  readonly signature_hex: string;
}
export interface TrustedSigner {
  readonly key_id: Identifier;
  readonly public_key_hex: Digest;
  readonly purpose: Payload["kind"];
  readonly deployment_id: Identifier;
  readonly service_id: Identifier;
  readonly tenant_id: Identifier;
}
